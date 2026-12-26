use std::env;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let ca = args
        .next()
        .ok_or("usage: graviola-client <ca.pem> <port> [tls12|tls13]")?;
    let port: u16 = args.next().ok_or("missing port")?.parse()?;
    let version = args.next().unwrap_or_default();
    let provider = vg_qual::restrict_versions(vg_qual::grav_provider(), &version);
    vg_qual::run_client(provider, &ca, port)
}
