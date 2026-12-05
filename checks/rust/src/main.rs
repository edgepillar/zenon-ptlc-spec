fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("fixture path");
    zenon_ptlc_conformance::check(&std::fs::read(path)?)?;
    if let Some(path) = args.next() {
        zenon_ptlc_conformance::check_nonce_boundaries(&std::fs::read(path)?)?;
    }
    Ok(())
}
