//! HTTPS trust for release downloads and S3, as the system has it.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::{crypto::aws_lc_rs::default_provider, ClientConfig, RootCertStore};
use rustls_native_certs::CertificateResult;
use std::sync::{Arc, LazyLock};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

struct Trust {
    config: TlsConfig,
    empty_store: Option<String>,
}

#[cfg(test)]
static ROOTS_LOADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

// Load roots for the first client, then reuse them for the lifetime of this
// process.
static ROOTS: LazyLock<CertificateResult> = LazyLock::new(|| {
    #[cfg(test)]
    ROOTS_LOADED.store(true, std::sync::atomic::Ordering::Release);
    rustls_native_certs::load_native_certs()
});

#[cfg(test)]
pub(crate) fn roots_loaded() -> bool {
    ROOTS_LOADED.load(std::sync::atomic::Ordering::Acquire)
}

static TRUST: LazyLock<Trust> = LazyLock::new(|| {
    let loaded = &*ROOTS;
    let empty_store = loaded.certs.is_empty().then(|| {
        let mut message = "no trusted CA certificates were loaded".to_owned();
        if let Some(error) = loaded.errors.first() {
            message.push_str(&format!(" ({error})"));
        }
        message.push_str(
            "; check SSL_CERT_FILE and SSL_CERT_DIR, or install the system CA certificates",
        );
        message
    });
    let certificates = loaded
        .certs
        .iter()
        .map(|cert| Certificate::from_der(cert.as_ref()).to_owned())
        .collect();
    Trust {
        config: TlsConfig::builder()
            .root_certs(RootCerts::Specific(Arc::new(certificates)))
            .unversioned_rustls_crypto_provider(Arc::new(default_provider()))
            .build(),
        empty_store,
    }
});

static CLIENT: LazyLock<ClientConfig> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(ROOTS.certs.iter().cloned());
    ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
});

/// The configuration of a client that trusts the system's certificates.
pub(crate) fn client_config() -> ClientConfig {
    CLIENT.clone()
}

/// The system's certificates for a client that takes them as PEM. It would
/// panic over one that rustls cannot read.
pub(crate) fn pem() -> String {
    let mut readable = RootCertStore::empty();
    ROOTS
        .certs
        .iter()
        .filter(|cert| readable.add((*cert).clone()).is_ok())
        .map(|cert| {
            let cert = STANDARD.encode(cert);
            format!("-----BEGIN CERTIFICATE-----\n{cert}\n-----END CERTIFICATE-----\n")
        })
        .collect()
}

pub(crate) fn config_builder() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder().tls_config(TRUST.config.clone())
}

pub(crate) fn download_error(error: anyhow::Error) -> anyhow::Error {
    match &TRUST.empty_store {
        Some(context) => error.context(context.clone()),
        None => error,
    }
}
