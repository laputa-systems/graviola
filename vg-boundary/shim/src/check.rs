//! The run-time checks the generated dispatchers make before each call.

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::dispatch::FN_COUNT;
use crate::spec::SPECS;

pub static CALLS: [AtomicU64; FN_COUNT] = [const { AtomicU64::new(0) }; FN_COUNT];
pub static VIOLATIONS: AtomicU64 = AtomicU64::new(0);
static STUB_RESULT: AtomicU64 = AtomicU64::new(1);

/// Sets what the Miri stand-in for the assembly returns.
pub fn set_stub_result(v: u64) {
    STUB_RESULT.store(v, Ordering::Relaxed);
}

pub fn enter(f: usize) {
    CALLS[f].fetch_add(1, Ordering::Relaxed);
    #[cfg(not(miri))]
    coverage::register();
}

#[cold]
#[track_caller]
pub fn violation(f: usize, b: usize, detail: core::fmt::Arguments<'_>) -> ! {
    VIOLATIONS.fetch_add(1, Ordering::Relaxed);
    let spec = &SPECS[f];
    panic!(
        "VG boundary violation: {}::{} safety bullet {}: {:?}: {}",
        spec.module, spec.name, b, spec.bullets[b].text, detail
    );
}

#[derive(Clone, Copy)]
pub struct Region {
    pub name: &'static str,
    pub ptr: *const u8,
    pub len: usize,
    pub write: bool,
    pub slices: Option<usize>,
    bullet: usize,
}

impl Region {
    pub fn new(
        f: usize,
        b: usize,
        name: &'static str,
        ptr: *const u8,
        len: Option<u128>,
        write: bool,
        slices: Option<usize>,
    ) -> Region {
        let len = match len {
            Some(l) if l <= isize::MAX as u128 => l as usize,
            _ => violation(f, b, format_args!("the length of `{name}` overflows")),
        };
        Region { name, ptr, len, write, slices, bullet: b }
    }

    fn start(&self) -> usize {
        self.ptr.addr()
    }

    fn end(&self) -> usize {
        self.start() + self.len
    }
}

fn find<'a>(f: usize, regions: &'a [Region], name: &str) -> &'a Region {
    match regions.iter().find(|r| r.name == name) {
        Some(r) => r,
        None => panic!("vg-boundary generator: {} has no region named {name}", SPECS[f].name),
    }
}

fn offsets(len: usize) -> impl Iterator<Item = usize> {
    let step = if cfg!(miri) { 1 } else { 4096 };
    (0..len).step_by(step).chain(core::iter::once(len - 1))
}

fn touch_one(f: usize, b: usize, name: &str, ptr: *const u8, len: usize, write: bool) {
    if len == 0 {
        return;
    }
    if ptr.is_null() {
        violation(f, b, format_args!("`{name}` is null with length {len}"));
    }
    if ptr.addr().checked_add(len).is_none() {
        violation(f, b, format_args!("`{name}` wraps around the address space"));
    }
    for off in offsets(len) {
        let p = ptr.wrapping_add(off) as *mut MaybeUninit<u8>;
        // SAFETY: this is the check: the contract says `p` is valid for
        // these accesses, and a violation faults here (or Miri reports it)
        // rather than inside the assembly.
        unsafe {
            let v = core::ptr::read_volatile(p);
            if write {
                core::ptr::write_volatile(p, v);
            }
        }
    }
}

fn listed(r: &Region) -> impl Iterator<Item = (*const u8, usize)> + '_ {
    let count = r.slices.unwrap_or(0);
    (0..count).map(move |i| {
        let pair = r.ptr.wrapping_add(i * 2 * size_of::<usize>()) as *const [usize; 2];
        // SAFETY: `touch` checked that the list is readable first.
        let [addr, len] = unsafe { core::ptr::read_unaligned(pair) };
        (core::ptr::with_exposed_provenance::<u8>(addr), len)
    })
}

pub fn touch(f: usize, regions: &[Region]) {
    for r in regions {
        touch_one(f, r.bullet, r.name, r.ptr, r.len, r.write);
        if r.slices.is_some() {
            let want = r.slices.unwrap().checked_mul(2 * size_of::<usize>());
            if want != Some(r.len) {
                violation(f, r.bullet, format_args!("slice list length mismatch"));
            }
            for (i, (p, l)) in listed(r).enumerate() {
                let _ = i;
                touch_one(f, r.bullet, r.name, p, l, false);
            }
        }
    }
}

fn overlap(a: (usize, usize), b: (usize, usize)) -> bool {
    a.1 > 0 && b.1 > 0 && a.0 < b.0 + b.1 && b.0 < a.0 + a.1
}

pub fn disjoint(f: usize, b: usize, regions: &[Region], x: &str, y: &str) {
    let rx = find(f, regions, x);
    let ry = find(f, regions, y);
    if overlap((rx.start(), rx.len), (ry.start(), ry.len)) {
        violation(
            f,
            b,
            format_args!("`{x}` [{:#x}, +{}) overlaps `{y}` [{:#x}, +{})", rx.start(), rx.len, ry.start(), ry.len),
        );
    }
}

/// `x` must not overlap `y` unless `y` is the same pointer as `same`.
pub fn disjoint_if_distinct(f: usize, b: usize, regions: &[Region], x: &str, y: &str, same: &str) {
    if find(f, regions, y).ptr != find(f, regions, same).ptr {
        disjoint(f, b, regions, x, y);
    }
}

pub fn disjoint_slices(f: usize, b: usize, regions: &[Region], x: &str, list: &str) {
    let rx = find(f, regions, x);
    let rl = find(f, regions, list);
    for (i, (p, l)) in listed(rl).enumerate() {
        if overlap((rx.start(), rx.len), (p.addr(), l)) {
            violation(f, b, format_args!("`{x}` overlaps slice {i} that `{list}` lists"));
        }
    }
}

pub fn same_or_disjoint(f: usize, b: usize, regions: &[Region], x: &str, y: &str) {
    let rx = find(f, regions, x);
    let ry = find(f, regions, y);
    if rx.start() != ry.start() && overlap((rx.start(), rx.len), (ry.start(), ry.len)) {
        violation(f, b, format_args!("`{x}` and `{y}` partially overlap"));
    }
}

/// The contract's stack clause: no buffer may lie in the `depth` bytes the
/// assembly uses below the return address. Our own frame is below the
/// caller's, so its address bounds the return address from below.
#[inline(never)]
pub fn stack(f: usize, b: usize, regions: &[Region], names: &[&str], depth: usize) {
    let marker = 0u8;
    let sp = core::hint::black_box(&marker as *const u8).addr();
    let low = sp.saturating_sub(depth + 4096);
    for n in names {
        let r = find(f, regions, n);
        if r.len > 0 && r.start() < sp && r.end() > low {
            violation(f, b, format_args!("`{n}` lies in the stack the assembly uses"));
        }
        if r.start().checked_add(r.len).is_none() {
            violation(f, b, format_args!("`{n}` wraps around the address space"));
        }
    }
}

/// The contract's wrap-around clause: no buffer may run past the end of the
/// address space.
pub fn no_wrap(f: usize, b: usize, regions: &[Region], names: &[&str]) {
    for n in names {
        let r = find(f, regions, n);
        if r.start().checked_add(r.len).is_none() {
            violation(f, b, format_args!("`{n}` wraps around the address space"));
        }
    }
}

pub fn value(f: usize, b: usize, ok: Option<bool>) {
    match ok {
        Some(true) => {}
        Some(false) => violation(f, b, format_args!("the value condition is false")),
        None => violation(f, b, format_args!("the value condition's arithmetic overflows")),
    }
}

pub fn table(f: usize, b: usize, p: *const ()) {
    if !crate::dispatch::all_tables().contains(&p) {
        violation(f, b, format_args!("{p:p} is not one of this crate's tables"));
    }
}

/// A data word of one of the crate's tables: the digest length is word 4
/// of an `Hmac` table and word 6 of an `MdHash` one.
pub fn table_word(p: *const (), word: usize) -> u128 {
    if !crate::dispatch::all_tables().contains(&p) {
        return u128::MAX;
    }
    // SAFETY: `p` is one of the crate's `'static` tables, and the generated
    // check names a word inside that table's type.
    (unsafe { *(p as *const usize).add(word) }) as u128
}

pub fn ceil_div(a: u128, b: u128) -> Option<u128> {
    if b == 0 { None } else { Some(a.div_ceil(b)) }
}

pub fn slices_total(regions: &[Region], name: &str) -> u128 {
    let r = regions.iter().find(|r| r.name == name).unwrap();
    listed(r).map(|(_, l)| l as u128).sum()
}

pub fn tail_zero(regions: &[Region], name: &str, n: usize) -> bool {
    let r = regions.iter().find(|r| r.name == name).unwrap();
    if r.len < n {
        return false;
    }
    // SAFETY: `touch` checked the region readable.
    (r.len - n..r.len).all(|i| unsafe { core::ptr::read_volatile(r.ptr.add(i) as *const MaybeUninit<u8>).assume_init() } == 0)
}

pub fn add(a: u128, b: u128) -> Option<u128> {
    a.checked_add(b)
}
pub fn sub(a: u128, b: u128) -> Option<u128> {
    a.checked_sub(b)
}
pub fn mul(a: u128, b: u128) -> Option<u128> {
    a.checked_mul(b)
}
pub fn div(a: u128, b: u128) -> Option<u128> {
    a.checked_div(b)
}
pub fn shl(a: u128, b: u128) -> Option<u128> {
    let s = u32::try_from(b).ok()?;
    let r = a.checked_shl(s)?;
    (r >> s == a).then_some(r)
}
pub fn pow(a: u128, b: u128) -> Option<u128> {
    a.checked_pow(u32::try_from(b).ok()?)
}

pub trait Stub {
    fn stub() -> Self;
}
impl Stub for () {
    fn stub() {}
}
impl Stub for u32 {
    fn stub() -> u32 {
        STUB_RESULT.load(Ordering::Relaxed) as u32
    }
}
impl Stub for u64 {
    fn stub() -> u64 {
        STUB_RESULT.load(Ordering::Relaxed)
    }
}
impl Stub for usize {
    fn stub() -> usize {
        STUB_RESULT.load(Ordering::Relaxed) as usize
    }
}

/// Miri's stand-in for the assembly: it writes zeros to every writable
/// region, as the assembly would write something there.
pub fn stub<R: Stub>(regions: &[Region]) -> R {
    for r in regions.iter().filter(|r| r.write) {
        for i in 0..r.len {
            // SAFETY: `touch` checked the region writable.
            unsafe { core::ptr::write_volatile(r.ptr.add(i) as *mut u8, 0) };
        }
    }
    R::stub()
}

#[cfg(not(miri))]
mod coverage {
    use std::io::Write as _;
    use std::sync::Once;

    unsafe extern "C" {
        fn atexit(cb: extern "C" fn()) -> core::ffi::c_int;
    }

    pub fn register() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            if std::env::var_os("VG_BOUNDARY_COVERAGE").is_some() {
                // SAFETY: `dump` is a plain `extern "C" fn` that lives for the program.
                unsafe { atexit(dump) };
            }
        });
    }

    extern "C" fn dump() {
        let Some(dir) = std::env::var_os("VG_BOUNDARY_COVERAGE") else { return };
        let path = std::path::Path::new(&dir).join(format!("calls.{}", std::process::id()));
        let Ok(mut f) = std::fs::File::create(path) else { return };
        for (i, c) in super::CALLS.iter().enumerate() {
            let n = c.load(core::sync::atomic::Ordering::Relaxed);
            if n > 0 {
                let _ = writeln!(f, "{} {}", crate::spec::SPECS[i].name, n);
            }
        }
    }
}
