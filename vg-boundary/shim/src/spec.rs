//! The safety contracts of the dispatchers, classified by the build script.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Checked,
    Partial,
    Unchecked,
}

pub struct Bullet {
    pub text: &'static str,
    pub kind: Kind,
    pub status: Status,
}

pub struct FnSpec {
    pub module: &'static str,
    pub name: &'static str,
    pub bullets: &'static [Bullet],
}

include!(concat!(env!("OUT_DIR"), "/specs.rs"));
