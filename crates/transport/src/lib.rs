//! QUIC transport wiring built on `quinn` + `rustls`, using the node's self-signed identity
//! certificate.
//!
//! The sender runs a [`Server`] (QUIC server); the receiver uses [`connect`] (QUIC client). For
//! stage S1 the client accepts any server certificate (trust on first use) and reads the peer's
//! fingerprint from the presented certificate; strict pinning against a ticket arrives in S2.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use keyp_identity::Identity;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// Application-layer protocol negotiated during the TLS handshake.
pub const ALPN: &[u8] = b"keyp/1";

/// A listening QUIC endpoint (the sender side).
pub struct Server {
    endpoint: quinn::Endpoint,
}

impl Server {
    /// Bind a server endpoint on `addr`, presenting `identity`'s certificate.
    pub fn bind(addr: SocketAddr, identity: &Identity) -> Result<Self> {
        let (cert_der, key_der) = identity.quic_certificate()?;
        let endpoint = quinn::Endpoint::server(server_config(cert_der, key_der)?, addr)?;
        Ok(Self { endpoint })
    }

    /// The actual local address (useful when binding to port 0).
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Wait for the next incoming connection.
    pub async fn accept(&self) -> Result<Connection> {
        let incoming = self.endpoint.accept().await.context("endpoint closed")?;
        Ok(Connection {
            inner: incoming.await?,
            _endpoint: None,
        })
    }
}

/// Connect to a sender at `addr` (the receiver side).
pub async fn connect(addr: SocketAddr) -> Result<Connection> {
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap())?;
    endpoint.set_default_client_config(client_config()?);
    let connection = endpoint.connect(addr, "keyp")?.await?;
    Ok(Connection {
        inner: connection,
        _endpoint: Some(endpoint),
    })
}

/// An established QUIC connection.
pub struct Connection {
    inner: quinn::Connection,
    /// Kept alive so a client-side endpoint outlives its connection.
    _endpoint: Option<quinn::Endpoint>,
}

impl Connection {
    /// Open a new bidirectional stream.
    pub async fn open_bi(&self) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        Ok(self.inner.open_bi().await?)
    }

    /// Accept the next bidirectional stream opened by the peer.
    pub async fn accept_bi(&self) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        Ok(self.inner.accept_bi().await?)
    }

    /// Fingerprint of the peer's identity, derived from the certificate it presented.
    ///
    /// `None` if the peer presented no certificate (e.g. the receiver, which does not authenticate
    /// in S1).
    pub fn peer_fingerprint(&self) -> Option<String> {
        let identity = self.inner.peer_identity()?;
        let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
        fingerprint_from_certificate(certs.first()?)
    }
}

/// Compute the identity fingerprint of a certificate: BLAKE3 of its SubjectPublicKeyInfo.
///
/// This matches [`Identity::fingerprint`](keyp_identity::Identity::fingerprint), which hashes the
/// same SPKI bytes, so the receiver can recognize the sender.
fn fingerprint_from_certificate(cert: &CertificateDer<'_>) -> Option<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    Some(
        blake3::hash(parsed.tbs_certificate.subject_pki.raw)
            .to_hex()
            .to_string(),
    )
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn server_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<quinn::ServerConfig> {
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let mut crypto = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];

    Ok(quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(Arc::new(crypto))?,
    )))
}

fn client_config() -> Result<quinn::ClientConfig> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert {
            provider: provider(),
        }))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN.to_vec()];

    Ok(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto)?,
    )))
}

/// A TLS verifier that accepts any server certificate (trust on first use for S1).
#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn client_and_server_exchange_bytes_over_a_stream() {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let data = recv.read_to_end(1024).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let conn = connect(addr).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        let echoed = recv.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"ping");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn receiver_sees_sender_fingerprint() {
        let identity = Identity::generate().unwrap();
        let expected = identity.fingerprint();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let _conn = server.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let conn = connect(addr).await.unwrap();
        assert_eq!(conn.peer_fingerprint().as_deref(), Some(expected.as_str()));

        server_task.await.unwrap();
    }
}
