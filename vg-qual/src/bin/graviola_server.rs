use std::env;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let cert = args
        .next()
        .ok_or("usage: graviola-server <cert.pem> <key.pem> [tls12|tls13]")?;
    let key = args.next().ok_or("missing key path")?;
    let version = args.next().unwrap_or_default();
    let provider = vg_qual::restrict_versions(vg_qual::grav_provider(), &version);
    vg_qual::run_server(provider, &cert, &key)
}
