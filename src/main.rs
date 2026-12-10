//! Minimal HTTPS probe for the Termux fallback in rustls-platform-verifier PR #275.

use std::error::Error;

use rustls::DEFAULT_VERSIONS;

fn main() -> Result<(), Box<dyn Error>> {
    let host = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "example.com".to_owned());
    let (version, response) = termux_verifier_probe::get(&host, DEFAULT_VERSIONS)?;
    println!(
        "https://{host} ({version:?}): {}",
        response.lines().next().unwrap_or_default()
    );
    println!("received {} bytes", response.len());
    Ok(())
}
