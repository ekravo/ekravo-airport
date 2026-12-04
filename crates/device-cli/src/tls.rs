//! Optional private-CA trust.
//!
//! Public deployments use the platform roots. A self-hosted Airport with a
//! private CA (or a locally generated test certificate) can be trusted with
//! `--ca-cert` / `AIRPORT_CA_CERT`, which applies to both the HTTP API and the
//! WebSocket listener. That is deliberately explicit: the client never disables
//! certificate verification.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use tokio_tungstenite::Connector;

fn read_ca(path: &Path) -> Result<Vec<u8>> {
    fs::read(path)
        .with_context(|| format!("could not read the CA certificate at {}", path.display()))
}

/// Build the HTTP client, trusting exactly the configured CA when one is given.
///
/// The HTTP path carries the bearer credential, so it must pin as tightly as
/// the WebSocket path does. `add_root_certificate` alone *adds* to the built-in
/// webpki roots, which would leave every publicly trusted certificate accepted
/// while `--ca-cert` looked like it pinned the connection. Disabling the
/// built-in roots makes both paths trust the configured CA and nothing else.
pub fn http_client(ca: Option<&Path>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("airport-device/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30));
    if let Some(path) = ca {
        let pem = read_ca(path)?;
        let certificate = reqwest::Certificate::from_pem(&pem)
            .context("the CA file is not a valid PEM certificate")?;
        builder = builder
            .tls_built_in_root_certs(false)
            .add_root_certificate(certificate);
    }
    builder.build().context("could not build the HTTP client")
}

/// Build a WebSocket TLS connector that trusts exactly the configured CA.
pub fn websocket_connector(ca: Option<&Path>) -> Result<Option<Connector>> {
    let Some(path) = ca else {
        return Ok(None);
    };
    let pem = read_ca(path)?;
    let mut store = RootCertStore::empty();
    let certificates = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .context("the CA file is not valid PEM")?;
    if certificates.is_empty() {
        return Err(anyhow!("the CA file contains no certificates"));
    }
    for certificate in certificates {
        store
            .add(certificate)
            .map_err(|error| anyhow!("the CA certificate was rejected: {error}"))?;
    }

    // Pick the provider explicitly: rustls 0.23 requires it when more than one
    // crypto backend is compiled in.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("could not configure TLS")?
        .with_root_certificates(store)
        .with_no_client_auth();

    Ok(Some(Connector::Rustls(Arc::new(config))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A configured CA must be *read*: a path that cannot be read fails the
    /// build instead of quietly leaving a client that trusts the public roots.
    ///
    /// The request-side effect of `tls_built_in_root_certs(false)` is only
    /// observable against a publicly trusted server, which an offline unit test
    /// cannot stand up, so the pinning itself is covered by construction: the
    /// CA branch is the only place a root is added, and it turns the built-in
    /// roots off at the same time.
    #[test]
    fn a_missing_ca_file_is_an_error() {
        let missing = std::env::temp_dir().join("airport-tls-does-not-exist.pem");
        let error = http_client(Some(&missing)).expect_err("a missing CA must fail");
        assert!(
            error
                .to_string()
                .contains("could not read the CA certificate"),
            "{error}"
        );

        // No CA means the platform roots, as before.
        assert!(http_client(None).is_ok());
    }

    /// Without a `--ca-cert` the connector is `None`, and the socket is opened
    /// by `tokio-tungstenite`, which builds a `ClientConfig` with
    /// `ClientConfig::builder()`. That call panics when rustls cannot pick a
    /// provider, which is exactly the state of this workspace (both `ring` and
    /// `aws_lc_rs` are compiled in). `main()` installs one explicitly; do the
    /// same here and prove the no-CA path builds instead of panicking.
    #[test]
    fn no_ca_connector_builds_with_the_process_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        assert!(
            websocket_connector(None)
                .expect("the no-CA connector must not fail")
                .is_none(),
            "no CA means the platform roots are used, not a pinned store"
        );

        // The builder the no-CA path ends up in (the root store contents do not
        // matter: the panic happens while resolving the crypto provider).
        // This is the call that used to panic.
        let config = ClientConfig::builder()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        assert!(config.alpn_protocols.is_empty());
    }
}
