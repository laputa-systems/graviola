//! Generates the checking dispatchers from the safety contracts that
//! lean/Emit.lean writes into the real crate's src/dispatch/*.rs.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::{env, fs};

struct Arg {
    name: String,
    ty: String,
}

struct Fun {
    module: String,
    name: String,
    args: Vec<Arg>,
    ret: Option<String>,
    bullets: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Memory,
    Disjoint,
    Stack,
    Value,
    Table,
    State,
    Random,
    Hygiene,
    Other,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Memory => "Memory",
            Kind::Disjoint => "Disjoint",
            Kind::Stack => "Stack",
            Kind::Value => "Value",
            Kind::Table => "Table",
            Kind::State => "State",
            Kind::Random => "Random",
            Kind::Hygiene => "Hygiene",
            Kind::Other => "Other",
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Checked,
    Partial,
    Unchecked,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Status::Checked => "Checked",
            Status::Partial => "Partial",
            Status::Unchecked => "Unchecked",
        }
    }
}

struct Region {
    name: String,
    len: String,
    write: bool,
    slices: Option<String>,
}

struct Plan {
    kind: Kind,
    status: Status,
    regions: Vec<Region>,
    code: Vec<String>,
    deferred: Vec<String>,
}

impl Plan {
    fn new(kind: Kind, status: Status) -> Plan {
        Plan { kind, status, regions: Vec::new(), code: Vec::new(), deferred: Vec::new() }
    }
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    println!("cargo:rerun-if-env-changed=VG_ASM_REAL");
    let real = env::var_os("VG_ASM_REAL").map(PathBuf::from).unwrap_or_else(|| {
        let package = if env::var("CARGO_PKG_NAME").is_ok_and(|n| n.ends_with("aarch64")) {
            "vg-asm-real-aarch64"
        } else {
            "vg-asm-real"
        };
        manifest.join("../../.work/vg-boundary").join(package)
    });
    let dispatch = real.join("src/dispatch");
    println!("cargo:rerun-if-changed={}", dispatch.display());
    let mut files: Vec<PathBuf> = fs::read_dir(&dispatch)
        .unwrap_or_else(|e| panic!("{}: {e}; run vg-boundary/setup.sh", dispatch.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs") && !p.ends_with("mod.rs"))
        .collect();
    files.sort();

    let mut funs = Vec::new();
    let mut modules = Vec::new();
    let mut tables = Vec::new();
    for path in &files {
        let module = path.file_stem().unwrap().to_str().unwrap().to_string();
        let text = fs::read_to_string(path).unwrap();
        if module == "fn_tables" {
            tables = parse_tables(&text);
        }
        parse_funs(&module, &text, &mut funs);
        modules.push(module);
    }

    let mut out = String::new();
    let mut specs = String::new();
    writeln!(specs, "pub static SPECS: &[crate::spec::FnSpec] = &[").unwrap();
    for f in &funs {
        let plans: Vec<Plan> = f.bullets.iter().map(|b| plan(f, b)).collect();
        writeln!(
            specs,
            "    crate::spec::FnSpec {{ module: {:?}, name: {:?}, bullets: &[",
            f.module, f.name
        )
        .unwrap();
        for (b, p) in f.bullets.iter().zip(&plans) {
            writeln!(
                specs,
                "        crate::spec::Bullet {{ text: {:?}, kind: crate::spec::Kind::{}, status: crate::spec::Status::{} }},",
                b,
                p.kind.name(),
                p.status.name()
            )
            .unwrap();
        }
        writeln!(specs, "    ] }},").unwrap();
    }
    writeln!(specs, "];").unwrap();

    writeln!(out, "pub const FN_COUNT: usize = {};", funs.len()).unwrap();
    let mut by_module: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, f) in funs.iter().enumerate() {
        by_module.entry(&f.module).or_default().push(i);
    }
    for m in &modules {
        writeln!(out, "pub mod {m} {{").unwrap();
        if m == "fn_tables" {
            writeln!(out, "    #[cfg(not(miri))]\n    pub use real::dispatch::fn_tables::*;").unwrap();
            for (name, ty, base) in &tables {
                writeln!(
                    out,
                    "    #[cfg(miri)]\n    pub fn {name}() -> &'static real::fn_tables::{ty} {{ &real::fn_tables::{base} }}"
                )
                .unwrap();
            }
        } else {
            writeln!(out, "    #[allow(unused_imports)]\n    pub use real::dispatch::{m}::*;").unwrap();
        }
        for &i in by_module.get(m.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
            emit_fun(&mut out, i, &funs[i]);
        }
        writeln!(out, "}}").unwrap();
    }

    writeln!(out, "pub fn all_tables() -> [*const (); {}] {{ [", tables.len()).unwrap();
    for (name, _, _) in &tables {
        writeln!(out, "    fn_tables::{name}() as *const _ as *const (),").unwrap();
    }
    writeln!(out, "] }}").unwrap();

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("dispatch.rs"), out).unwrap();
    fs::write(out_dir.join("specs.rs"), specs).unwrap();
}

fn parse_tables(text: &str) -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    let mut cur: Option<(String, String)> = None;
    let mut last = String::new();
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("pub fn ") {
            let name = rest.split('(').next().unwrap().to_string();
            let ty = rest.rsplit("crate::fn_tables::").next().unwrap().trim_end_matches(" {").to_string();
            cur = Some((name, ty));
        } else if l.trim_start().starts_with("&crate::fn_tables::") {
            last = l.trim().trim_start_matches("&crate::fn_tables::").trim_end_matches(';').to_string();
        } else if l == "}" {
            if let Some((n, t)) = cur.take() {
                v.push((n, t, last.clone()));
            }
        }
    }
    v
}

fn parse_funs(module: &str, text: &str, funs: &mut Vec<Fun>) {
    let mut doc: Vec<String> = Vec::new();
    for l in text.lines() {
        if let Some(d) = l.strip_prefix("///") {
            doc.push(d.trim().to_string());
        } else if let Some(rest) = l.strip_prefix("pub unsafe fn ") {
            let name = rest.split('(').next().unwrap().to_string();
            let open = rest.find('(').unwrap();
            let close = rest.rfind(')').unwrap();
            let args = split_args(&rest[open + 1..close]);
            let tail = rest[close + 1..].trim().trim_end_matches('{').trim();
            let ret = tail.strip_prefix("->").map(|t| t.trim().to_string());
            let safety = doc.iter().position(|d| d == "# Safety");
            let bullets = match safety {
                Some(s) => doc[s + 1..]
                    .iter()
                    .filter_map(|d| d.strip_prefix("* ").map(str::to_string))
                    .collect(),
                None => Vec::new(),
            };
            funs.push(Fun { module: module.to_string(), name, args, ret, bullets });
            doc.clear();
        } else if !l.starts_with("#[") {
            doc.clear();
        }
    }
}

fn split_args(s: &str) -> Vec<Arg> {
    let mut v = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '<' | '[' | '(' => depth += 1,
            '>' | ']' | ')' => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 {
            v.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        v.push(cur.trim().to_string());
    }
    v.into_iter()
        .map(|a| {
            let (n, t) = a.split_once(':').unwrap();
            Arg { name: n.trim().to_string(), ty: t.trim().to_string() }
        })
        .collect()
}

fn ticked(s: &str) -> Vec<String> {
    s.split('`').skip(1).step_by(2).map(str::to_string).collect()
}

fn clean_name(n: &str) -> String {
    n.trim_start_matches('*').to_string()
}

fn plan(f: &Fun, b: &str) -> Plan {
    if let Some(p) = plan_memory(f, b) {
        return p;
    }
    if b.contains("bytes of stack below") {
        return plan_stack(b);
    }
    if b.contains("wrap around the end of the address space") {
        return plan_wrap(b);
    }
    if b.contains("must not overlap") {
        return plan_disjoint(f, b);
    }
    if let Some(p) = plan_manual(f, b) {
        return p;
    }
    let lower = b.to_lowercase();
    let hygiene = ["unspecified", "working space", "must destroy", "destroy scratch", "are secret", "private workspace", "may contain secrets"];
    let random = ["random", "fresh independent"];
    let state = ["written by", "must hold", "must have passed", "must come from", "initialized by", "for the result to be", "prepared format", "must equal shake256", "must equal the sha-512", "must satisfy", "must originate", "exact length", "must equal the public key", "accepted", "caller must assure"];
    if hygiene.iter().any(|k| lower.contains(k)) && !lower.contains("must be") {
        return Plan::new(Kind::Hygiene, Status::Unchecked);
    }
    if random.iter().any(|k| lower.contains(k)) {
        return Plan::new(Kind::Random, Status::Unchecked);
    }
    if state.iter().any(|k| lower.contains(k)) {
        let mut p = plan_value(f, b);
        p.kind = Kind::State;
        if p.status == Status::Checked {
            p.status = Status::Partial;
        }
        return p;
    }
    if hygiene.iter().any(|k| lower.contains(k)) {
        let mut p = plan_value(f, b);
        if p.status == Status::Unchecked {
            p.kind = Kind::Hygiene;
        }
        return p;
    }
    plan_value(f, b)
}

fn len_expr(f: &Fun, s: &str) -> Option<String> {
    let s = s.trim();
    let s = s.strip_prefix('`').unwrap_or(s);
    let s = s.strip_suffix('`').unwrap_or(s);
    let s: String = s.chars().filter(|&c| c != ',').collect();
    expr(f, &s)
}

fn plan_memory(f: &Fun, b: &str) -> Option<Plan> {
    let (subject, rest) = b.split_once(" must be valid for ")?;
    let names = ticked(subject);
    if names.len() != 1 {
        return None;
    }
    let name = clean_name(&names[0]);
    let (write, rest) = if let Some(r) = rest.strip_prefix("reads and writes of ") {
        (true, r)
    } else if let Some(r) = rest.strip_prefix("reads of ") {
        (false, r)
    } else {
        return None;
    };
    let (len, tail) = rest.split_once(" bytes")?;
    let mut p = Plan::new(Kind::Memory, Status::Checked);
    let Some(len) = len_expr(f, len) else {
        return Some(Plan::new(Kind::Memory, Status::Unchecked));
    };
    let mut region = Region { name: name.clone(), len, write, slices: None };
    let tail = tail.trim();
    if tail == "." {
    } else if tail == ", and each slice it lists for reads of its length in bytes." {
        let count = f.args.iter().find(|a| a.name.ends_with("_count"))?.name.clone();
        region.slices = Some(count);
    } else if let Some(t) = tail.strip_prefix(", and ") {
        let (second, rest) = t.split_once(" for reads and writes of ")?;
        let second = clean_name(&ticked(second)[0]);
        let (len2, rest) = rest.split_once(" bytes")?;
        let len2 = len_expr(f, len2)?;
        if rest.trim() != ". The two pointers must be identical or their regions disjoint." {
            return None;
        }
        p.code.push(format!("crate::check::same_or_disjoint(F, B, &regions, {:?}, {:?});", name, second));
        p.regions.push(region);
        p.regions.push(Region { name: second, len: len2, write: true, slices: None });
        return Some(p);
    } else {
        return None;
    }
    p.regions.push(region);
    Some(p)
}

fn plan_disjoint(f: &Fun, b: &str) -> Plan {
    let (lhs, rhs) = b.split_once(" must not overlap ").unwrap();
    let left: Vec<String> = ticked(lhs).iter().map(|n| clean_name(n)).collect();
    let rhs = rhs.split(" (distinct Rust objects never do)").next().unwrap();
    let each_other = rhs.starts_with("each other");
    let mut right: Vec<(String, Option<String>)> = Vec::new();
    let mut slices = Vec::new();
    let parts: Vec<&str> = rhs.split('`').collect();
    let mut i = 1;
    while i < parts.len() {
        let before = parts[i - 1];
        let after = parts.get(i + 1).copied().unwrap_or("");
        if before.ends_with("the slices ") && after.starts_with(" lists") {
            slices.push(clean_name(parts[i]));
        } else if after == " when distinct from " && i + 2 < parts.len() {
            right.push((clean_name(parts[i]), Some(clean_name(parts[i + 2]))));
            i += 2;
        } else {
            right.push((clean_name(parts[i]), None));
        }
        i += 2;
    }
    let mut p = Plan::new(Kind::Disjoint, Status::Checked);
    if left.is_empty() || f.args.is_empty() {
        p.status = Status::Unchecked;
        return p;
    }
    if each_other {
        for i in 0..left.len() {
            for j in i + 1..left.len() {
                p.code.push(format!("crate::check::disjoint(F, B, &regions, {:?}, {:?});", left[i], left[j]));
            }
        }
    }
    for l in &left {
        for (r, unless) in &right {
            match unless {
                Some(u) => p.code.push(format!("crate::check::disjoint_if_distinct(F, B, &regions, {l:?}, {r:?}, {u:?});")),
                None => p.code.push(format!("crate::check::disjoint(F, B, &regions, {l:?}, {r:?});")),
            }
        }
        for s in &slices {
            p.code.push(format!("crate::check::disjoint_slices(F, B, &regions, {:?}, {:?});", l, s));
        }
    }
    p
}

fn plan_stack(b: &str) -> Plan {
    let cut = b.find(" may overlap").or_else(|| b.find(" must not overlap")).unwrap();
    let names: Vec<String> = ticked(&b[..cut]).iter().map(|n| clean_name(n)).collect();
    let depth = b
        .split(" bytes of stack below")
        .next()
        .and_then(|t| t.rsplit(' ').next())
        .and_then(|n| n.replace(',', "").parse::<u64>().ok())
        .expect("the stack clause names a depth");
    let mut p = Plan::new(Kind::Stack, Status::Checked);
    let list: Vec<String> = names.iter().map(|n| format!("{n:?}")).collect();
    p.code.push(format!("crate::check::stack(F, B, &regions, &[{}], {depth});", list.join(", ")));
    p
}

fn plan_wrap(b: &str) -> Plan {
    let list: Vec<String> = ticked(b).iter().map(|n| format!("{:?}", clean_name(n))).collect();
    let mut p = Plan::new(Kind::Stack, Status::Checked);
    p.code.push(format!("crate::check::no_wrap(F, B, &regions, &[{}]);", list.join(", ")));
    p
}

fn plan_manual(f: &Fun, b: &str) -> Option<Plan> {
    let has = |n: &str| f.args.iter().any(|a| a.name == n);
    let mut p = Plan::new(Kind::Table, Status::Checked);
    if b.contains("tables of functions of this crate (`fn_tables`), and the CPU must support") {
        let n = clean_name(&ticked(b)[0]);
        p.code.push(format!("crate::check::table(F, B, {n} as *const ());"));
        return Some(p);
    }
    if b.contains("is a table of HMAC") || b.contains(" names MGF1's hash function") || b.starts_with("`hash` names the hash function") {
        let n = clean_name(&ticked(b)[0]);
        p.code.push(format!("crate::check::table(F, B, {n} as *const ());"));
        return Some(p);
    }
    if let Some(head) = b.strip_suffix(" names.") {
        if let Some((subject, table)) = head.split_once(" must be the digest length of the hash function ") {
            let n = clean_name(&ticked(subject)[0]);
            let t = clean_name(&ticked(table)[0]);
            let arg = f.args.iter().find(|a| a.name == t)?;
            let word = if arg.ty.contains("; 6]") { 4 } else if arg.ty.contains("; 11]") { 6 } else { return None };
            p.kind = Kind::Value;
            p.deferred.push(format!("crate::check::value(F, B, Some(({n} as u128) == crate::check::table_word({t} as *const (), {word})));"));
            return Some(p);
        }
    }
    if b.starts_with("(p_len, q_len) must be (128,20), (256,20), (256,28), (256,32), or (384,32).") && has("p_len") && has("q_len") {
        p.kind = Kind::Value;
        p.deferred.push("crate::check::value(F, B, Some([(128, 20), (256, 20), (256, 28), (256, 32), (384, 32)].contains(&(p_len as u128, q_len as u128))));".to_string());
        return Some(p);
    }
    if b.starts_with("`out_len` must be at most 255 times the digest length") && has("hmac") {
        p.kind = Kind::Value;
        p.deferred.push("crate::check::value(F, B, Some((out_len as u128) <= 255 * crate::check::table_word(hmac as *const (), 4)));".to_string());
        return Some(p);
    }
    if b == "The slices `src` lists must be `len` bytes long in all." {
        p.kind = Kind::Value;
        p.deferred.push("crate::check::value(F, B, Some(crate::check::slices_total(&regions, \"src\") == len as u128));".to_string());
        return Some(p);
    }
    if b.starts_with("The last 8 bytes of `*dk` (its flag) must be zero.") {
        p.kind = Kind::State;
        p.deferred.push("crate::check::value(F, B, Some(crate::check::tail_zero(&regions, \"dk\", 8)));".to_string());
        return Some(p);
    }
    None
}

fn plan_value(f: &Fun, b: &str) -> Plan {
    let mut text = b.trim_end_matches('.').to_string();
    let mut partial = false;
    while let Some(open) = outside_ticks(&text, " (") {
        let Some(close) = text[open..].find(')') else { break };
        let inner = text[open + 2..open + close].to_string();
        if inner.starts_with("for ") {
            partial = true;
        }
        text.replace_range(open..open + close + 1, "");
    }
    let clauses: Vec<String> = text
        .split("; ")
        .flat_map(|c| c.split(", and ").map(str::to_string).collect::<Vec<_>>())
        .collect();
    let mut checks = Vec::new();
    let mut failed = 0;
    let mut subjects: Vec<String> = Vec::new();
    for c in &clauses {
        match clause(f, c, &mut subjects) {
            Some(mut v) => checks.append(&mut v),
            None => failed += 1,
        }
    }
    let status = if checks.is_empty() {
        Status::Unchecked
    } else if failed > 0 || partial {
        Status::Partial
    } else {
        Status::Checked
    };
    let mut p = Plan::new(Kind::Value, status);
    if status == Status::Unchecked {
        p.kind = Kind::Other;
    }
    for c in checks {
        p.deferred.push(format!("crate::check::value(F, B, (|| -> Option<bool> {{ Some({c}) }})());"));
    }
    p
}

fn split_outside<'a>(s: &'a str, seps: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = s;
    loop {
        let next = seps.iter().filter_map(|p| outside_ticks(rest, p).map(|i| (i, p.len()))).min();
        match next {
            Some((i, n)) => {
                out.push(&rest[..i]);
                rest = &rest[i + n..];
            }
            None => {
                out.push(rest);
                return out;
            }
        }
    }
}

fn outside_ticks(s: &str, pat: &str) -> Option<usize> {
    let mut inside = false;
    for (i, c) in s.char_indices() {
        if c == '`' {
            inside = !inside;
        } else if !inside && s[i..].starts_with(pat) {
            return Some(i);
        }
    }
    None
}

fn clause(f: &Fun, c: &str, subjects: &mut Vec<String>) -> Option<Vec<String>> {
    let c = c.trim();
    let preds = [" must be ", " must equal ", " must not exceed "];
    let mut subj_text = None;
    let mut pred = c;
    let mut verb = " must be ";
    for v in preds {
        if let Some((s, p)) = c.split_once(v) {
            subj_text = Some(s);
            pred = p;
            verb = v;
            break;
        }
    }
    if subj_text.is_none() {
        let starts = [" at most ", " at least ", " less than ", " from ", " between ", " in "];
        for s in starts {
            if let Some(i) = c.find(s) {
                subj_text = Some(&c[..i]);
                pred = &c[i + 1..];
                break;
            }
        }
    }
    if let Some(s) = subj_text {
        let mut v = Vec::new();
        for part in split_outside(s, &[" and "]) {
            for p2 in split_outside(part, &[", "]) {
                let e = side(f, p2)?;
                v.push(e);
            }
        }
        *subjects = v;
    }
    if subjects.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let pred = pred.trim();
    let pred = pred.strip_suffix(" words").unwrap_or(pred);
    let pred = match pred.find(", ") {
        Some(i) if pred.starts_with("at most ") && !pred[i..].contains(" or ") => &pred[..i],
        _ => pred,
    };
    if verb == " must not exceed " {
        let r = side(f, pred)?;
        for s in subjects.iter() {
            out.push(format!("{s} <= {r}"));
        }
        return Some(out);
    }
    for s in subjects.iter() {
        if pred == "positive" {
            out.push(format!("{s} > 0"));
        } else if let Some(r) = pred.strip_prefix("in ") {
            let (lo, hi, incl) = if let Some((a, b)) = r.split_once("..=") {
                (a, b, true)
            } else {
                let (a, b) = r.split_once("..")?;
                (a, b, false)
            };
            let lo = side(f, lo)?;
            let hi = side(f, hi)?;
            out.push(format!("{lo} <= {s} && {s} {} {hi}", if incl { "<=" } else { "<" }));
        } else if let Some(r) = pred.strip_prefix("between ").or_else(|| pred.strip_prefix("from ")) {
            let (a, b) = r.split_once(" and ").or_else(|| r.split_once(" to "))?;
            let lo = side(f, a)?;
            let hi = side(f, b)?;
            out.push(format!("{lo} <= {s} && {s} <= {hi}"));
        } else if let Some(r) = pred.strip_prefix("at least ") {
            if let Some((a, b)) = r.split_once(" and at most ") {
                let lo = side(f, a)?;
                let hi = side(f, b)?;
                out.push(format!("{lo} <= {s} && {s} <= {hi}"));
            } else {
                let lo = side(f, r)?;
                out.push(format!("{s} >= {lo}"));
            }
        } else if let Some(r) = pred.strip_prefix("at most ") {
            let hi = side(f, r)?;
            out.push(format!("{s} <= {hi}"));
        } else if let Some(r) = pred.strip_prefix("less than ") {
            let hi = side(f, r)?;
            out.push(format!("{s} < {hi}"));
        } else {
            let alts: Vec<&str> = split_outside(pred, &[" or ", ", "])
                .into_iter()
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            let mut es = Vec::new();
            for a in alts {
                es.push(side(f, a)?);
            }
            let ors: Vec<String> = es.iter().map(|e| format!("{s} == {e}")).collect();
            out.push(format!("({})", ors.join(" || ")));
        }
    }
    Some(out)
}

fn side(f: &Fun, s: &str) -> Option<String> {
    let s = s.trim();
    let s = s.strip_prefix('`').unwrap_or(s);
    let s = s.strip_suffix('`').unwrap_or(s);
    if s.contains('`') {
        return None;
    }
    expr(f, s)
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(u128),
    Id(String),
    Op(&'static str),
}

fn superscript(c: char) -> Option<u32> {
    "⁰¹²³⁴⁵⁶⁷⁸⁹".chars().position(|x| x == c).map(|p| p as u32)
}

fn lex(s: &str) -> Option<Vec<Tok>> {
    let s = s.replace('−', "-").replace("size_of::<usize>()", "SIZEOFUSIZE");
    let cs: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut v = Vec::new();
    while i < cs.len() {
        let c = cs[i];
        if c.is_whitespace() {
            i += 1;
        } else if c.is_ascii_digit() {
            let mut n: u128 = 0;
            while i < cs.len() && (cs[i].is_ascii_digit() || cs[i] == '_') {
                if cs[i] != '_' {
                    n = n.checked_mul(10)?.checked_add(cs[i].to_digit(10)? as u128)?;
                }
                i += 1;
            }
            v.push(Tok::Num(n));
            if i < cs.len() && superscript(cs[i]).is_some() {
                let mut e: u32 = 0;
                while i < cs.len() {
                    let Some(d) = superscript(cs[i]) else { break };
                    e = e * 10 + d;
                    i += 1;
                }
                v.push(Tok::Op("^"));
                v.push(Tok::Num(e as u128));
            }
        } else if c.is_ascii_alphabetic() || c == '_' {
            let st = i;
            while i < cs.len() && (cs[i].is_ascii_alphanumeric() || cs[i] == '_') {
                i += 1;
            }
            v.push(Tok::Id(cs[st..i].iter().collect()));
        } else if c == '<' && cs.get(i + 1) == Some(&'<') {
            v.push(Tok::Op("<<"));
            i += 2;
        } else {
            let op = match c {
                '+' => "+",
                '-' => "-",
                '*' => "*",
                '/' => "/",
                '^' => "^",
                '(' => "(",
                ')' => ")",
                '[' => "[",
                ']' => "]",
                '⌈' => "⌈",
                '⌉' => "⌉",
                ',' => ",",
                _ => return None,
            };
            v.push(Tok::Op(op));
            i += 1;
        }
    }
    Some(v)
}

fn expr(f: &Fun, s: &str) -> Option<String> {
    let toks = lex(s)?;
    if toks.is_empty() {
        return None;
    }
    let mut p = Parser { f, toks, i: 0 };
    let e = p.shift()?;
    if p.i != p.toks.len() {
        return None;
    }
    Some(e)
}

struct Parser<'a> {
    f: &'a Fun,
    toks: Vec<Tok>,
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i)
    }
    fn eat(&mut self, op: &str) -> bool {
        if self.peek() == Some(&Tok::Op(match op {
            "<<" => "<<",
            "+" => "+",
            "-" => "-",
            "*" => "*",
            "/" => "/",
            "^" => "^",
            "(" => "(",
            ")" => ")",
            "[" => "[",
            "]" => "]",
            "⌈" => "⌈",
            "⌉" => "⌉",
            "," => ",",
            _ => return false,
        })) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn shift(&mut self) -> Option<String> {
        let mut l = self.add()?;
        while self.eat("<<") {
            let r = self.add()?;
            l = format!("crate::check::shl({l}, {r})?");
        }
        Some(l)
    }
    fn add(&mut self) -> Option<String> {
        let mut l = self.mul()?;
        loop {
            if self.eat("+") {
                let r = self.mul()?;
                l = format!("crate::check::add({l}, {r})?");
            } else if self.eat("-") {
                let r = self.mul()?;
                l = format!("crate::check::sub({l}, {r})?");
            } else {
                return Some(l);
            }
        }
    }
    fn mul(&mut self) -> Option<String> {
        let mut l = self.pow()?;
        loop {
            if self.eat("*") {
                let r = self.pow()?;
                l = format!("crate::check::mul({l}, {r})?");
            } else if self.eat("/") {
                let r = self.pow()?;
                l = format!("crate::check::div({l}, {r})?");
            } else {
                return Some(l);
            }
        }
    }
    fn pow(&mut self) -> Option<String> {
        let b = self.atom()?;
        if self.eat("^") {
            let e = self.pow()?;
            return Some(format!("crate::check::pow({b}, {e})?"));
        }
        Some(b)
    }
    fn atom(&mut self) -> Option<String> {
        if self.eat("⌈") {
            let l = self.pow()?;
            if !self.eat("/") {
                return None;
            }
            let r = self.pow()?;
            if !self.eat("⌉") {
                return None;
            }
            return Some(format!("crate::check::ceil_div({l}, {r})?"));
        }
        if let Some(Tok::Id(id)) = self.peek().cloned() {
            if matches!(id.as_str(), "max" | "floor" | "ceil") && self.toks.get(self.i + 1) == Some(&Tok::Op("(")) {
                self.i += 2;
                let out = match id.as_str() {
                    "max" => {
                        let a = self.shift()?;
                        if !self.eat(",") {
                            return None;
                        }
                        let b = self.shift()?;
                        format!("{a}.max({b})")
                    }
                    "floor" => self.shift()?,
                    _ => {
                        let l = self.pow()?;
                        if !self.eat("/") {
                            return None;
                        }
                        let r = self.pow()?;
                        format!("crate::check::ceil_div({l}, {r})?")
                    }
                };
                if !self.eat(")") {
                    return None;
                }
                return Some(out);
            }
        }
        if self.eat("(") {
            let e = self.shift()?;
            if !self.eat(")") {
                return None;
            }
            return Some(e);
        }
        match self.peek()?.clone() {
            Tok::Num(n) => {
                self.i += 1;
                Some(format!("{n}u128"))
            }
            Tok::Id(id) => {
                self.i += 1;
                if id == "SIZEOFUSIZE" {
                    return Some("(core::mem::size_of::<usize>() as u128)".to_string());
                }
                if id == "P_MAX" {
                    return Some("274877906880u128".to_string());
                }
                let a = self.f.args.iter().find(|a| a.name == id)?;
                if self.eat("[") {
                    let Tok::Num(k) = self.peek()?.clone() else { return None };
                    self.i += 1;
                    if !self.eat("]") {
                        return None;
                    }
                    if a.ty.starts_with("*const [") || a.ty.starts_with("*mut [") {
                        return Some(format!("(unsafe {{ (*{id})[{k}] }} as u128)"));
                    }
                    if a.ty.starts_with("*const ") || a.ty.starts_with("*mut ") {
                        return Some(format!("(unsafe {{ *{id}.add({k}) }} as u128)"));
                    }
                    return None;
                }
                if a.ty.starts_with('*') || a.ty.contains("Dit") {
                    return None;
                }
                Some(format!("({id} as u128)"))
            }
            Tok::Op(_) => None,
        }
    }
}

fn emit_fun(out: &mut String, idx: usize, f: &Fun) {
    let plans: Vec<Plan> = f.bullets.iter().map(|b| plan(f, b)).collect();
    let params: Vec<String> = f.args.iter().map(|a| format!("{}: {}", a.name, a.ty)).collect();
    let names: Vec<String> = f.args.iter().map(|a| a.name.clone()).collect();
    let ret = f.ret.as_deref().unwrap_or("()");
    writeln!(out, "    #[allow(clippy::too_many_arguments, unused_variables, unused_unsafe, unused_parens, unused_comparisons, clippy::all)]").unwrap();
    writeln!(out, "    #[inline]").unwrap();
    writeln!(out, "    pub unsafe fn {}({}) -> {} {{", f.name, params.join(", "), ret).unwrap();
    writeln!(out, "        const F: usize = {idx};").unwrap();
    writeln!(out, "        crate::check::enter(F);").unwrap();
    let mut regions = Vec::new();
    for (b, p) in plans.iter().enumerate() {
        for r in &p.regions {
            regions.push((b, r));
        }
    }
    writeln!(out, "        let regions: [crate::check::Region; {}] = [", regions.len()).unwrap();
    for (b, r) in &regions {
        let slices = match &r.slices {
            Some(c) => format!("Some({c})"),
            None => "None".to_string(),
        };
        writeln!(
            out,
            "            crate::check::Region::new(F, {b}, {:?}, {} as *const u8, (|| -> Option<u128> {{ Some({}) }})(), {}, {slices}),",
            r.name, r.name, r.len, r.write
        )
        .unwrap();
    }
    writeln!(out, "        ];").unwrap();
    writeln!(out, "        crate::check::touch(F, &regions);").unwrap();
    for (b, p) in plans.iter().enumerate() {
        for c in &p.code {
            writeln!(out, "        {{ const B: usize = {b}; {c} }}").unwrap();
        }
    }
    for (b, p) in plans.iter().enumerate() {
        for c in &p.deferred {
            writeln!(out, "        {{ const B: usize = {b}; {c} }}").unwrap();
        }
    }
    writeln!(out, "        #[cfg(not(miri))]").unwrap();
    writeln!(out, "        // SAFETY: the caller upholds this function's contract, the same as the real one's.").unwrap();
    writeln!(out, "        {{ unsafe {{ real::dispatch::{}::{}({}) }} }}", f.module, f.name, names.join(", ")).unwrap();
    writeln!(out, "        #[cfg(miri)]").unwrap();
    writeln!(out, "        {{ crate::check::stub(&regions) }}").unwrap();
    writeln!(out, "    }}").unwrap();
}
