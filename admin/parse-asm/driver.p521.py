from driver import Architecture_aarch64, Architecture_amd64, RustDriver
from parse import parse_file


def emit(architecture, source_path, output_path):
    with open(source_path) as source, open(output_path, "w") as output:
        driver = RustDriver(output, architecture)
        driver.emit_rust_function(
            "bignum_mod_n521_9",
            parameter_map=[
                ("inout", "z.as_mut_ptr() => _"),
                ("inout", "x.as_ptr() => _"),
            ],
            rust_decl="fn bignum_mod_n521_9(z: &mut [u64; 9], x: &[u64; 9])",
        )
        parse_file(source, driver)


if __name__ == "__main__":
    emit(
        Architecture_amd64,
        "../../thirdparty/s2n-bignum/x86/p521/bignum_mod_n521_9.S",
        "../../graviola/src/low/x86_64/bignum_mod_n521.rs",
    )
    emit(
        Architecture_aarch64,
        "../../thirdparty/s2n-bignum/arm/p521/bignum_mod_n521_9.S",
        "../../graviola/src/low/aarch64/bignum_mod_n521.rs",
    )
