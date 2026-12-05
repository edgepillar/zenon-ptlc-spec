fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).expect("fixture path");
    zenon_ptlc_conformance::check(&std::fs::read(path)?)
}
