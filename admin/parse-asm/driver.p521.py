from driver import Architecture_aarch64, Architecture_amd64, RustDriver
from parse import parse_file


FUNCTIONS = (
    (
        "p521_jadd",
        "p521_jadd",
        [
            ("inout", "res.as_mut_ptr() => _"),
            ("inout", "p1.as_ptr() => _"),
            ("inout", "p2.as_ptr() => _"),
        ],
        "fn p521_jadd(res: &mut [u64; 27], p1: &[u64; 27], p2: &[u64; 27])",
    ),
    (
        "bignum_mod_n521_9",
        "bignum_mod_n521",
        [
            ("inout", "z.as_mut_ptr() => _"),
            ("inout", "x.as_ptr() => _"),
        ],
        "fn bignum_mod_n521_9(z: &mut [u64; 9], x: &[u64; 9])",
    ),
    (
        "bignum_inv_p521",
        "bignum_inv_p521",
        [
            ("inout", "z.as_mut_ptr() => _"),
            ("inout", "x.as_ptr() => _"),
        ],
        "fn bignum_inv_p521(z: &mut [u64; 9], x: &[u64; 9])",
    ),
    (
        "bignum_mul_p521",
        "bignum_mul_p521",
        [
            ("inout", "z.as_mut_ptr() => _"),
            ("inout", "x.as_ptr() => _"),
            ("inout", "y.as_ptr() => _"),
        ],
        "fn bignum_mul_p521(z: &mut [u64; 9], x: &[u64; 9], y: &[u64; 9])",
    ),
    (
        "p521_jscalarmul",
        "p521_jscalarmul",
        [
            ("inout", "res.as_mut_ptr() => _"),
            ("inout", "scalar.as_ptr() => _"),
            ("inout", "point.as_ptr() => _"),
        ],
        "fn p521_jscalarmul(res: &mut [u64; 27], scalar: &[u64; 9], point: &[u64; 27])",
    ),
)


def emit(architecture, source_arch, output_arch, scalar_mul_end):
    for name, module, parameter_map, rust_decl in FUNCTIONS:
        source_path = f"../../thirdparty/s2n-bignum/{source_arch}/p521/{name}.S"
        output_path = f"../../graviola/src/low/{output_arch}/{module}.rs"
        with open(source_path) as source, open(output_path, "w") as output:
            driver = RustDriver(output, architecture)
            driver.emit_rust_function(
                name,
                parameter_map=parameter_map,
                rust_decl=rust_decl,
                hoist=("proc", scalar_mul_end, "ret")
                if name == "p521_jscalarmul"
                else (
                    ("proc", "Lp521_jadd_local_sub_p521", "ret")
                    if name == "p521_jadd" and output_arch == "aarch64"
                    else None
                ),
            )
            parse_file(source, driver)


if __name__ == "__main__":
    emit(
        Architecture_amd64,
        "x86",
        "x86_64",
        "Lp521_jscalarmul_sqr_p521",
    )
    emit(
        Architecture_aarch64,
        "arm",
        "aarch64",
        "Lp521_jscalarmul_sub_p521",
    )
