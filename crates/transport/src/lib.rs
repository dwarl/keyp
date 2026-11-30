//! QUIC transport wiring built on `quinn` + `rustls`, using the node's self-signed identity
//! certificate.
//!
//! The sender runs a [`Server`] (QUIC server); the receiver uses [`connect`] (QUIC client). The
//! dev/LAN path ([`connect`]) accepts any server certificate (trust on first use) and reads the
//! peer's fingerprint from the presented certificate; the by-key path ([`connect_on`]) instead
//! pins the peer's identity fingerprint from the ticket and rejects any mismatch.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use keyp_identity::Identity;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// Application-layer protocol negotiated during the TLS handshake.
pub const ALPN: &[u8] = b"keyp/1";

/// Application close code for a transfer abandoned on purpose (`done` is 0).
pub const CANCELLED: u32 = 1;

/// How long [`Connection::cancel`] lets stream resets reach the peer before closing, and then
/// keeps the closed connection around so the close itself goes out.
const CANCEL_LINGER: std::time::Duration = std::time::Duration::from_millis(500);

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

    /// Bind a PUBLIC server endpoint on `addr` with hardening limits (idle timeout, stream caps,
    /// pending-handshake cap). Internet-facing services (discovery) use this; [`Server::bind`]
    /// keeps quinn defaults.
    pub fn bind_public(addr: SocketAddr, identity: &Identity) -> Result<Self> {
        let (cert_der, key_der) = identity.quic_certificate()?;
        let mut config = server_config(cert_der, key_der)?;
        config.transport_config(public_server_transport_config());
        config.max_incoming(PUBLIC_MAX_INCOMING);
        let endpoint = quinn::Endpoint::server(config, addr)?;
        Ok(Self { endpoint })
    }

    /// Bind a server endpoint on an externally-provided socket (e.g. magicsock).
    pub fn bind_on(socket: Arc<dyn quinn::AsyncUdpSocket>, identity: &Identity) -> Result<Self> {
        let (cert_der, key_der) = identity.quic_certificate()?;
        let runtime = quinn::default_runtime().context("no async runtime available")?;
        let mut server_config = server_config(cert_der, key_der)?;
        server_config.transport_config(relay_transport_config());
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )?;
        Ok(Self { endpoint })
    }

    /// The actual local address (useful when binding to port 0).
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Wait for the next successfully established incoming connection.
    ///
    /// Per-connection failures (TLS/ALPN mismatch, a client abandoning its handshake) are NOT
    /// fatal: one hostile or broken peer must not stop a listening endpoint from serving the
    /// next one. Only "endpoint closed" errors out.
    pub async fn accept(&self) -> Result<Connection> {
        loop {
            let incoming = self.endpoint.accept().await.context("endpoint closed")?;
            match incoming.await {
                Ok(connection) => {
                    return Ok(Connection {
                        inner: connection,
                        _endpoint: None,
                    })
                }
                Err(e) => tracing::warn!(error = %e, "incoming connection failed"),
            }
        }
    }

    /// Wait for the next connection attempt without completing its handshake, so the caller can
    /// validate, refuse or handshake it concurrently. Errors only once the endpoint is closed.
    pub async fn accept_incoming(&self) -> Result<quinn::Incoming> {
        self.endpoint.accept().await.context("endpoint closed")
    }

    /// Wait until every connection on this endpoint has cleanly drained — flushes a graceful
    /// `Connection::close` so the peer reliably sees it before teardown.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

/// Connect to a server at `addr`, **trust-on-first-use**: this accepts ANY server certificate and
/// reads the peer's fingerprint without verifying it.
///
/// Use this ONLY for the deliberately-untrusted discovery/mailbox servers and the dev/LAN
/// `--connect` mode. The authenticated file-transfer path MUST use [`connect_on`] (identity-pinned
/// from the ticket); never route an authenticated transfer through `connect`. A future
/// `dangerous-lan` cargo feature could gate the dev/LAN modes out of release builds.
pub async fn connect(addr: SocketAddr) -> Result<Connection> {
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap())?;
    endpoint.set_default_client_config(client_config()?);
    let connection = endpoint.connect(addr, "keyp")?.await?;
    Ok(Connection {
        inner: connection,
        _endpoint: Some(endpoint),
    })
}

/// Connect over an externally-provided socket, pinning the server's identity fingerprint.
///
/// `synthetic_addr` is the address quinn associates with the peer; over a real socket it is the
/// server's address, over magicsock it is a fixed synthetic address. `pinned` is the expected
/// identity fingerprint (from the ticket); the handshake fails if the presented cert does not match.
pub async fn connect_on(
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    synthetic_addr: SocketAddr,
    pinned: [u8; 32],
) -> Result<Connection> {
    let endpoint = client_endpoint_on(socket, pinned)?;
    let connection = endpoint.connect(synthetic_addr, "keyp")?.await?;
    Ok(Connection {
        inner: connection,
        _endpoint: Some(endpoint),
    })
}

/// A client endpoint over an externally-provided socket whose connections pin the server's
/// identity fingerprint, as in [`connect_on`].
pub fn client_endpoint_on(
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    pinned: [u8; 32],
) -> Result<quinn::Endpoint> {
    let runtime = quinn::default_runtime().context("no async runtime available")?;
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )?;
    let mut client_config = client_config_pinned(pinned)?;
    client_config.transport_config(relay_transport_config());
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

/// An established QUIC connection.
pub struct Connection {
    inner: quinn::Connection,
    /// Kept alive so a client-side endpoint outlives its connection.
    _endpoint: Option<quinn::Endpoint>,
}

impl From<quinn::Connection> for Connection {
    /// Wrap a server-side connection whose handshake completed (see [`Server::accept_incoming`]).
    fn from(inner: quinn::Connection) -> Self {
        Self {
            inner,
            _endpoint: None,
        }
    }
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

    /// Open a new unidirectional stream.
    pub async fn open_uni(&self) -> Result<quinn::SendStream> {
        Ok(self.inner.open_uni().await?)
    }

    /// Accept the next unidirectional stream opened by the peer.
    pub async fn accept_uni(&self) -> Result<quinn::RecvStream> {
        Ok(self.inner.accept_uni().await?)
    }

    /// Per-connection value both ends derive from the TLS session (RFC 5705 exporter). Signing it
    /// binds an identity proof to this exact connection.
    pub fn identity_binding(&self) -> Result<[u8; 32]> {
        self.exporter(b"EXPORTER-keyp-identity-v1")
    }

    /// 32 bytes of TLS exporter keying material for `label` (empty context): equal on both ends of
    /// this connection, different per connection and per label.
    pub fn exporter(&self, label: &[u8]) -> Result<[u8; 32]> {
        let mut out = [0u8; 32];
        self.inner
            .export_keying_material(&mut out, label, b"")
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        Ok(out)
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

    /// Remote (peer) address of this connection.
    pub fn remote_address(&self) -> SocketAddr {
        self.inner.remote_address()
    }

    /// Initiate a graceful application close (code 0, reason `done`). The CONNECTION_CLOSE frame
    /// is delivered by the endpoint driver, so the closing side must keep its endpoint alive
    /// until drained (see [`Server::wait_idle`], or hold the client endpoint while awaiting
    /// `closed`).
    pub fn close(&self) {
        self.inner.close(0u32.into(), b"done");
    }

    /// Close with an application `code` and `reason` the peer can read (see
    /// [`Connection::closed_by_peer_with`]). Delivery works as for [`Connection::close`].
    pub fn close_with(&self, code: u32, reason: &[u8]) {
        self.inner.close(code.into(), reason);
    }

    /// Abandon the connection: close it with [`CANCELLED`], so the peer can tell a deliberate
    /// cancel from a network failure (see [`Connection::cancelled_by_peer`]). Reset open streams
    /// with [`CANCELLED`] first ([`cancel_streams`]): unlike the close, those frames are
    /// retransmitted until the peer has them.
    ///
    /// Safe to call while the caller is being torn down: the connection is kept for a moment, so
    /// those frames and the close still go out after the last `Connection` is dropped.
    pub fn cancel(&self) {
        let Some(runtime) = quinn::default_runtime() else {
            self.inner.close(CANCELLED.into(), b"cancelled");
            return;
        };
        let handles = (self.inner.clone(), self._endpoint.clone());
        let rt = runtime.clone();
        runtime.spawn(Box::pin(async move {
            sleep(&*rt, CANCEL_LINGER).await;
            handles.0.close(CANCELLED.into(), b"cancelled");
            sleep(&*rt, CANCEL_LINGER).await;
            drop(handles);
        }));
    }

    /// Whether the peer closed this connection with [`Connection::cancel`]. Ask before closing
    /// it ourselves: a local close replaces the recorded reason.
    pub fn cancelled_by_peer(&self) -> bool {
        self.closed_by_peer_with(CANCELLED)
    }

    /// Whether the peer closed this connection with application `code`. Ask before closing it
    /// ourselves: a local close replaces the recorded reason.
    pub fn closed_by_peer_with(&self, code: u32) -> bool {
        matches!(
            self.inner.close_reason(),
            Some(quinn::ConnectionError::ApplicationClosed(close))
                if close.error_code == code.into()
        )
    }

    /// Resolve once the connection has closed (peer close or transport error).
    pub async fn closed(&self) {
        let _ = self.inner.closed().await;
    }
}

/// Whether a connect failed because the peer never answered (handshake timeout).
pub fn is_timeout(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<quinn::ConnectionError>(),
        Some(quinn::ConnectionError::TimedOut)
    )
}

/// Reset a transfer's streams with [`CANCELLED`] (see [`Connection::cancel`]).
pub fn cancel_streams(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) {
    let _ = send.reset(CANCELLED.into());
    let _ = recv.stop(CANCELLED.into());
}

/// Whether a stream I/O error means the peer cancelled: it reset or stopped the stream, or closed
/// the connection, with [`CANCELLED`].
pub fn is_peer_cancel(error: &std::io::Error) -> bool {
    let code = quinn::VarInt::from_u32(CANCELLED);
    let closed = |e: &quinn::ConnectionError| matches!(e, quinn::ConnectionError::ApplicationClosed(c) if c.error_code == code);
    let Some(inner) = error.get_ref() else {
        return false;
    };
    if let Some(e) = inner.downcast_ref::<quinn::ReadError>() {
        return match e {
            quinn::ReadError::Reset(c) => *c == code,
            quinn::ReadError::ConnectionLost(e) => closed(e),
            _ => false,
        };
    }
    if let Some(e) = inner.downcast_ref::<quinn::WriteError>() {
        return match e {
            quinn::WriteError::Stopped(c) => *c == code,
            quinn::WriteError::ConnectionLost(e) => closed(e),
            _ => false,
        };
    }
    false
}

async fn sleep(runtime: &dyn quinn::Runtime, duration: std::time::Duration) {
    let mut timer = runtime.new_timer(std::time::Instant::now() + duration);
    std::future::poll_fn(|cx| timer.as_mut().poll(cx)).await;
}

/// Raw identity fingerprint of a certificate: BLAKE3 of its SubjectPublicKeyInfo.
///
/// Matches [`Identity::id_fingerprint`](keyp_identity::Identity::id_fingerprint).
fn fingerprint_bytes_from_certificate(cert: &CertificateDer<'_>) -> Option<[u8; 32]> {
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    Some(*blake3::hash(parsed.tbs_certificate.subject_pki.raw).as_bytes())
}

/// Hex form of [`fingerprint_bytes_from_certificate`], matching [`Identity::fingerprint`].
fn fingerprint_from_certificate(cert: &CertificateDer<'_>) -> Option<String> {
    Some(
        blake3::Hash::from(fingerprint_bytes_from_certificate(cert)?)
            .to_hex()
            .to_string(),
    )
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Pings sent by the connecting side so that a quiet but healthy connection (the receiver at the
/// accept prompt, or hashing partial data) outlives quinn's 30 s idle timeout.
const KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(10);

/// Transport config for the relay path: magicsock prepends a 17-byte header (1 tag + 16-byte
/// session id) to every QUIC datagram. QUIC forces a 1200-byte floor on the initial MTU, so we
/// keep 1200 (outer datagram ≤ 1217, fine on any path ≥ 1280) and cap MTU discovery so a probed
/// inner packet plus the header never exceeds a conservative 1452-byte outer datagram.
fn relay_transport_config() -> Arc<quinn::TransportConfig> {
    const RELAY_HEADER: u16 = 17;
    const SAFE_OUTER_MTU: u16 = 1452;
    let mut mtud = quinn::MtuDiscoveryConfig::default();
    mtud.upper_bound(SAFE_OUTER_MTU - RELAY_HEADER);
    let mut config = quinn::TransportConfig::default();
    config.initial_mtu(1200).mtu_discovery_config(Some(mtud));
    config.keep_alive_interval(Some(KEEP_ALIVE));

    // Throughput tuning for the transfer path. The relay only forwards opaque datagrams —
    // congestion control and flow control run end-to-end between the two peers — so this is a
    // client-side change that needs no server redeploy. BBR keeps the pipe full on lossy / higher-
    // RTT paths where the default loss-based controller collapses on every loss; the larger windows
    // lift the bandwidth-delay-product cap so a single stream can fill a fast link.
    config.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    config.stream_receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
    config.receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    config.send_window(16 * 1024 * 1024);

    Arc::new(config)
}

/// Connection attempts a PUBLIC server endpoint buffers before refusing new ones (quinn: 65536).
const PUBLIC_MAX_INCOMING: usize = 1024;

/// Transport config for PUBLIC server endpoints (discovery): bound how long an idle or half-open
/// connection may live and how many concurrent streams one client may open. Dev/LAN and test
/// endpoints ([`Server::bind`]) keep quinn defaults.
fn public_server_transport_config() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_secs(30)).expect("30s fits"),
    ));
    config.max_concurrent_bidi_streams(quinn::VarInt::from_u32(16));
    config.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    Arc::new(config)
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

    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto)?));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn client_config_pinned(pinned: [u8; 32]) -> Result<quinn::ClientConfig> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerCert {
            provider: provider(),
            pinned,
        }))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN.to_vec()];

    Ok(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto)?,
    )))
}

/// Accepts any server certificate — trust-on-first-use; see [`connect`]. Never use on an
/// authenticated path.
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

/// A TLS verifier that checks the standard handshake signature AND pins the peer's identity
/// fingerprint to an expected value (from the ticket). This replaces S1's trust-on-first-use.
#[derive(Debug)]
struct PinnedServerCert {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pinned: [u8; 32],
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // The SPKI fingerprint pin is the entire trust decision; the certificate's X.509 validity
        // period and chain are intentionally NOT checked — a self-signed identity cert has no
        // meaningful notBefore/notAfter or issuing CA.
        let fingerprint = fingerprint_bytes_from_certificate(end_entity).ok_or(
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding),
        )?;
        if fingerprint != self.pinned {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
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
    async fn identity_binding_matches_on_both_sides() {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();
        let accept = tokio::spawn(async move { (server.accept().await.unwrap(), server) });
        let client_conn = connect(addr).await.unwrap();
        let (server_conn, _server) = accept.await.unwrap();
        assert_eq!(
            server_conn.identity_binding().unwrap(),
            client_conn.identity_binding().unwrap()
        );
    }

    #[tokio::test]
    async fn identity_binding_differs_between_connections() {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let a = server.accept().await.unwrap();
            let b = server.accept().await.unwrap();
            (a, b, server)
        });
        let first = connect(addr).await.unwrap();
        let second = connect(addr).await.unwrap();
        let _held = accept.await.unwrap();
        assert_ne!(
            first.identity_binding().unwrap(),
            second.identity_binding().unwrap()
        );
    }

    #[tokio::test]
    async fn uni_stream_round_trip() {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            recv.read_to_end(1024).await.unwrap()
        });
        let conn = connect(addr).await.unwrap();
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(b"hi").await.unwrap();
        send.finish().unwrap();
        assert_eq!(server_task.await.unwrap(), b"hi");
    }

    /// Slow on purpose: outlives quinn's 30 s default idle timeout. Run with `--ignored`.
    #[tokio::test]
    #[ignore = "takes 35 s"]
    async fn an_idle_transfer_connection_stays_open() {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let connection = server.accept().await.unwrap();
            let (mut tx, mut rx) = connection.accept_bi().await.unwrap();
            let mut byte = [0u8; 1];
            while rx.read_exact(&mut byte).await.is_ok() {
                tx.write_all(&byte).await.unwrap();
            }
        });
        let connection = connect(addr).await.unwrap();
        let (mut tx, mut rx) = connection.open_bi().await.unwrap();
        let mut byte = [0u8; 1];
        tx.write_all(b"a").await.unwrap();
        rx.read_exact(&mut byte).await.unwrap();

        tokio::time::sleep(std::time::Duration::from_secs(35)).await;

        tx.write_all(b"b").await.unwrap();
        rx.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"b");
        echo.abort();
    }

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
    async fn the_peer_tells_a_cancel_from_a_plain_close() {
        for cancel in [true, false] {
            let identity = Identity::generate().unwrap();
            let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
            let addr = server.local_addr().unwrap();
            let server_task = tokio::spawn(async move {
                let conn = server.accept().await.unwrap();
                conn.closed().await;
                conn.cancelled_by_peer()
            });

            let conn = connect(addr).await.unwrap();
            if cancel {
                conn.cancel();
            } else {
                conn.close();
            }

            let seen = tokio::time::timeout(Duration::from_secs(5), server_task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(seen, cancel);
            assert!(!conn.cancelled_by_peer(), "our own close is not the peer's");
        }
    }

    #[tokio::test]
    async fn a_reader_recognises_a_cancelled_stream() {
        use tokio::io::AsyncReadExt;
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let (_tx, mut rx) = conn.accept_bi().await.unwrap();
            let mut buf = [0u8; 1024];
            // Through tokio's `AsyncRead`, as keyp-core reads, so the error is an `io::Error`.
            let error = AsyncReadExt::read_exact(&mut rx, &mut buf)
                .await
                .unwrap_err();
            is_peer_cancel(&error)
        });

        let conn = connect(addr).await.unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        tx.write_all(b"partial").await.unwrap();
        cancel_streams(&mut tx, &mut rx);
        conn.cancel();

        let seen = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .unwrap()
            .unwrap();
        assert!(seen);
        assert!(!is_peer_cancel(&std::io::Error::other("unrelated")));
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

    /// Wrap a fresh loopback UDP socket as an abstract socket, the way magicsock will later.
    fn abstract_loopback_socket() -> Arc<dyn quinn::AsyncUdpSocket> {
        let runtime = quinn::default_runtime().unwrap();
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        runtime.wrap_udp_socket(std_sock).unwrap()
    }

    #[tokio::test]
    async fn pinned_client_connects_to_matching_server_over_abstract_socket() {
        let identity = Identity::generate().unwrap();
        let pinned = identity.id_fingerprint();

        let server = Server::bind_on(abstract_loopback_socket(), &identity).unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let data = recv.read_to_end(1024).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let conn = connect_on(abstract_loopback_socket(), addr, pinned)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        let echoed = recv.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"ping");

        server_task.await.unwrap();
    }

    /// A client config negotiating a wrong ALPN — its handshake must fail server-side.
    fn client_config_with_bogus_alpn() -> quinn::ClientConfig {
        let mut crypto = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert {
                provider: provider(),
            }))
            .with_no_client_auth();
        crypto.alpn_protocols = vec![b"bogus/1".to_vec()];
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto).unwrap()))
    }

    #[tokio::test]
    async fn accept_survives_a_failed_handshake() {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // ONE accept call must outlive the hostile attempt and return the good connection.
            let conn = server.accept().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let data = recv.read_to_end(1024).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        // Hostile: wrong ALPN → the handshake fails; the server must keep listening.
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(client_config_with_bogus_alpn());
        let hostile = endpoint.connect(addr, "keyp").unwrap().await;
        assert!(hostile.is_err(), "bogus ALPN must fail the handshake");

        // The same accept() call now serves a legitimate client.
        let conn = connect(addr).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(1024).await.unwrap(), b"ping");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn pinned_client_rejects_a_different_identity() {
        let server_identity = Identity::generate().unwrap();
        let wrong_pin = Identity::generate().unwrap().id_fingerprint();

        let server = Server::bind_on(abstract_loopback_socket(), &server_identity).unwrap();
        let addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let _ = server.accept().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            connect_on(abstract_loopback_socket(), addr, wrong_pin),
        )
        .await;
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "connecting with a wrong pin must fail"
        );

        server_task.abort();
    }
}
