//! The committed precondition table matches the contracts the build script
//! parsed. Set VG_BOUNDARY_BLESS=1 to rewrite it.

#[test]
fn table_is_current() {
    let path = if cfg!(target_arch = "aarch64") {
        concat!(env!("CARGO_MANIFEST_DIR"), "/preconditions-aarch64.md")
    } else {
        concat!(env!("CARGO_MANIFEST_DIR"), "/preconditions.md")
    };
    let want = vg_boundary::table();
    if std::env::var_os("VG_BOUNDARY_BLESS").is_some() {
        std::fs::write(path, &want).unwrap();
    }
    let have = std::fs::read_to_string(path).unwrap_or_default();
    assert!(have == want, "{path} is stale; rerun with VG_BOUNDARY_BLESS=1");
    println!("{}", vg_boundary::summary());
}
