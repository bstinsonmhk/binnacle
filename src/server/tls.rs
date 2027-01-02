//! The TLS side of DNS over TLS (RFC 7858): the certificate and the settings.
//!
//! What happens on a connection once it is encrypted is in `tcp`, which does not
//! care whether it is.

use std::{fs, io, path::Path, sync::Arc};

use rustls::{
    ServerConfig,
    crypto::CryptoProvider,
    pki_types::{
        CertificateDer, PrivateKeyDer,
        pem::{self, PemObject},
    },
    server::ResolvesServerCert,
    sign::CertifiedKey,
    version::{TLS12, TLS13},
};
use tokio_rustls::TlsAcceptor;

/// What a client may name as the protocol it wants to speak (RFC 7858 section 3.2).
/// One that names only others is turned away, and one that names none is served.
const ALPN: &[u8] = b"dot";

/// Why there is no usable certificate. None of these contain anything of the key.
#[derive(Debug, thiserror::Error)]
pub enum CertificateError {
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: String,
        /// The operating system's reason.
        source: io::Error,
    },
    /// The file of the certificate has none in it.
    #[error("{0} holds no certificate in PEM form")]
    NoCertificate(String),
    /// The file of the key has none in it.
    #[error("{0} holds no private key in PEM form, or one that is encrypted or damaged")]
    NoKey(String),
    /// Both are there, and cannot be used together.
    #[error(
        "the certificate and its key cannot be used: {0}; the key has to belong to the first \
         certificate in the file"
    )]
    Unusable(rustls::Error),
    /// The certificate is fine, and the TLS library refuses our settings. A mistake in
    /// this program.
    #[error("internal error in the settings for TLS: {0}")]
    Settings(rustls::Error),
}

/// Reads a certificate, with those that vouch for it after it, and its key. Both
/// files are in PEM form, as in a Kubernetes Secret of the type `kubernetes.io/tls`.
pub fn read_certificate(certificate: &Path, key: &Path) -> Result<CertifiedKey, CertificateError> {
    let read = |path: &Path| {
        fs::read(path).map_err(|source| CertificateError::Read {
            path: path.display().to_string(),
            source,
        })
    };
    let chain = CertificateDer::pem_slice_iter(&read(certificate)?)
        .collect::<Result<Vec<_>, pem::Error>>()
        .ok()
        .filter(|chain| !chain.is_empty())
        .ok_or_else(|| CertificateError::NoCertificate(certificate.display().to_string()))?;
    // The reason stays out, because it can quote the file.
    let key = PrivateKeyDer::from_pem_slice(&read(key)?)
        .map_err(|_| CertificateError::NoKey(key.display().to_string()))?;
    CertifiedKey::from_der(chain, key, &provider()).map_err(CertificateError::Unusable)
}

/// The TLS settings for DNS over TLS.
///
/// `certificates` is asked at each full handshake, so it can change its mind while
/// the server runs.
pub fn acceptor(certificates: Arc<dyn ResolvesServerCert>) -> Result<TlsAcceptor, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&TLS13, &TLS12])?
        .with_no_client_auth()
        .with_cert_resolver(certificates);
    config.alpn_protocols = vec![ALPN.to_vec()];
    // Lets a client come back without a full handshake. The ticket holds the state,
    // so this takes no memory here. Tickets are good for at most 12 hours, and their
    // keys are random, replaced every 6 hours and never leave the process.
    config.ticketer = rustls::crypto::ring::Ticketer::new()?;
    // Queries before the end of the handshake ("early data") could be replayed by
    // others. Zero is the default, and has to stay.
    config.max_early_data_size = 0;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn provider() -> CryptoProvider {
    // Deprecated in favour of a second cryptography library, which we do not want.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use rcgen::{CertifiedKey as Made, KeyPair, generate_simple_self_signed};

    use super::*;
    use crate::block::testing::Directory;

    fn made() -> Made<KeyPair> {
        generate_simple_self_signed(["dns.test".to_owned()]).unwrap()
    }

    /// In lines of 64 characters, as everybody writes it.
    fn pem(kind: &str, der: &[u8]) -> String {
        let base64 = data_encoding::BASE64.encode(der);
        let lines = base64.as_bytes().chunks(64).map(String::from_utf8_lossy);
        let lines = lines.collect::<Vec<_>>().join("\n");
        format!("-----BEGIN {kind}-----\n{lines}\n-----END {kind}-----\n")
    }

    fn cert_pem(made: &Made<KeyPair>) -> String {
        pem("CERTIFICATE", made.cert.der())
    }

    fn key_pem(made: &Made<KeyPair>) -> String {
        pem("PRIVATE KEY", &made.signing_key.serialize_der())
    }

    #[test]
    fn a_certificate_is_read_with_its_chain() {
        let directory = Directory::new();
        let paths = ["tls.crt", "tls.key"].map(|name| directory.path().join(name));
        let (ours, issuer) = (made(), made());
        fs::write(&paths[0], cert_pem(&ours) + &cert_pem(&issuer)).unwrap();
        fs::write(&paths[1], key_pem(&ours)).unwrap();
        let read = read_certificate(&paths[0], &paths[1]).unwrap();
        assert_eq!(
            read.cert,
            [ours.cert.der().clone(), issuer.cert.der().clone()]
        );
    }

    #[test]
    fn what_is_wrong_is_said_without_showing_the_key() {
        let directory = Directory::new();
        let [crt, key, missing] =
            ["tls.crt", "tls.key", "missing"].map(|name| directory.path().join(name));
        let (ours, other) = (made(), made());
        let (good_crt, good_key, other_key) = (cert_pem(&ours), key_pem(&ours), key_pem(&other));
        let cut = good_key.lines().take(2).collect::<Vec<_>>().join("\n");
        let secret = good_key.lines().nth(1).unwrap();
        let damaged = good_key.replace(secret, &format!("-----{secret}"));
        for (crt_text, key_text, reason) in [
            ("", &*good_key, "tls.crt holds no certificate"),
            (&*good_key, &*good_key, "tls.crt holds no certificate"),
            (&*good_crt, "", "tls.key holds no private key"),
            (&*good_crt, &*good_crt, "tls.key holds no private key"),
            (&*good_crt, &*cut, "tls.key holds no private key"),
            (&*good_crt, &*damaged, "tls.key holds no private key"),
            (
                &*good_crt,
                &*other_key,
                "the key has to belong to the first",
            ),
        ] {
            fs::write(&crt, crt_text).unwrap();
            fs::write(&key, key_text).unwrap();
            let error = read_certificate(&crt, &key).unwrap_err();
            let text = format!("{error} {error:?}");
            assert!(text.contains(reason), "{text}");
            assert!(!text.contains(secret), "{text}");
        }
        let error = read_certificate(&crt, &missing).unwrap_err().to_string();
        assert!(
            error.contains("cannot read") && error.contains("missing"),
            "{error}"
        );
    }
}
