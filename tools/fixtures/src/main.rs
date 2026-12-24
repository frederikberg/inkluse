//! `inkluse-fixtures <out-dir> [entries]`: writes the synthetic archive.

fn main() -> Result<(), inkluse_fixtures::Error> {
    let mut args = std::env::args().skip(1);
    let out = args
        .next()
        .ok_or("usage: inkluse-fixtures <out-dir> [entries]")?;
    let mut params = inkluse_fixtures::Params::standard();
    if let Some(n) = args.next() {
        params.entries = n.parse()?;
    }
    let f = inkluse_fixtures::generate(std::path::Path::new(&out), &params)?;
    println!("{}", serde_json::to_string_pretty(&f.manifest)?);
    Ok(())
}
