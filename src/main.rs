//! Minimal HTTPS probe for the Termux fallback in rustls-platform-verifier PR #275.

use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use rustls_platform_verifier::BuilderVerifierExt;

fn main() -> Result<(), Box<dyn Error>> {
    let host = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "example.com".to_owned());

    #[expect(deprecated, reason = "ring keeps the Termux cross-build simple")]
    let provider = rustls::crypto::ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();

    let mut server = TcpStream::connect((host.as_str(), 443))?;
    let server_name = ServerName::try_from(host.as_str())?.to_owned();
    let mut client = ClientConnection::new(Arc::new(config), server_name)?;

    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    client.writer().write_all(request.as_bytes())?;

    let mut response = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        if client.wants_write() {
            client.write_tls(&mut server)?;
        }
        if client.wants_read() {
            if client.read_tls(&mut server)? == 0 {
                break;
            }
            client.process_new_packets()?;
        }
        while let Ok(n) = client.reader().read(&mut buf) {
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
        }
        if !client.is_handshaking() && !client.wants_read() && !client.wants_write() {
            break;
        }
    }

    let text = String::from_utf8_lossy(&response);
    println!(
        "https://{host}: {}",
        text.lines().next().unwrap_or("<empty>")
    );
    println!("received {} bytes", response.len());
    Ok(())
}
