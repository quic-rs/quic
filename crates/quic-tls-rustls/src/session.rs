//! Pure-Rust TLS 1.3 QUIC handshake driver bridging `rustls::quic` and `quic_core::Connection`.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};

use quic_core::{Connection, CoreError, CryptoLevel, Role, TransportParameters};
use quic_crypto::{CipherSuite, QuicVersion, TrafficSecret};
use rustls::pki_types::ServerName;
use rustls::quic::{
    ClientConnection, Connection as QuicTlsConnection, KeyChange, ServerConnection,
    Version as RustlsQuicVersion,
};
use rustls::{CipherSuite as RustlsCipherSuite, ClientConfig, KeyLog, ServerConfig};
use zeroize::Zeroizing;

/// Errors returned while driving a pure-Rust TLS 1.3 QUIC handshake.
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsError {
    /// Underlying `rustls` handshake or certificate verification error.
    Rustls {
        /// Underlying TLS error.
        error: rustls::Error,
        /// Optional TLS alert code to signal in `CRYPTO_ERROR`.
        alert: Option<u8>,
    },
    /// Error returned by [`quic_core::Connection`].
    Core(CoreError),
    /// Negotiated TLS cipher suite is not supported by [`quic_crypto`].
    UnsupportedCipherSuite,
    /// Required TLS 1.3 handshake or traffic secrets were not produced.
    MissingTrafficSecrets,
    /// Peer QUIC transport parameters were missing or invalid.
    InvalidTransportParameters,
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rustls { error, alert } => match alert {
                Some(code) => write!(f, "tls error (alert 0x{code:02x}): {error}"),
                None => write!(f, "tls error: {error}"),
            },
            Self::Core(e) => write!(f, "quic core error: {e}"),
            Self::UnsupportedCipherSuite => f.write_str("unsupported tls 1.3 cipher suite"),
            Self::MissingTrafficSecrets => f.write_str("missing tls 1.3 traffic secrets"),
            Self::InvalidTransportParameters => f.write_str("invalid quic transport parameters"),
        }
    }
}

impl std::error::Error for TlsError {}

impl From<CoreError> for TlsError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

/// Progress reported by [`TlsSession::drive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeStatus {
    /// Handshake is still in progress; continue pumping `poll_transmit` / `on_rx_datagram`.
    InProgress,
    /// TLS 1.3 handshake completed and 1-RTT keys + peer transport parameters are installed.
    Complete,
}

/// Per-session zeroizing capture of TLS 1.3 traffic secrets emitted synchronously by `rustls`
/// when Handshake and 1-RTT key schedules are derived.
#[derive(Default)]
struct CapturedSecrets {
    client_hs: Option<Zeroizing<[u8; 32]>>,
    server_hs: Option<Zeroizing<[u8; 32]>>,
    client_app: Option<Zeroizing<[u8; 32]>>,
    server_app: Option<Zeroizing<[u8; 32]>>,
}

struct SecretCapture {
    inner: Mutex<CapturedSecrets>,
}

impl fmt::Debug for SecretCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCapture")
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl SecretCapture {
    fn new() -> Self {
        Self {
            inner: Mutex::new(CapturedSecrets::default()),
        }
    }

    fn take_handshake(&self) -> Option<(TrafficSecret, TrafficSecret)> {
        let mut g = self.inner.lock().expect("secret capture lock poisoned");
        let c = g.client_hs.take()?;
        let s = g.server_hs.take()?;
        Some((TrafficSecret::new(*c), TrafficSecret::new(*s)))
    }

    fn take_application(&self) -> Option<(TrafficSecret, TrafficSecret)> {
        let mut g = self.inner.lock().expect("secret capture lock poisoned");
        let c = g.client_app.take()?;
        let s = g.server_app.take()?;
        Some((TrafficSecret::new(*c), TrafficSecret::new(*s)))
    }
}

impl KeyLog for SecretCapture {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        let Ok(arr): Result<[u8; 32], _> = secret.try_into() else {
            return;
        };
        let mut g = self.inner.lock().expect("secret capture lock poisoned");
        match label {
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => g.client_hs = Some(Zeroizing::new(arr)),
            "SERVER_HANDSHAKE_TRAFFIC_SECRET" => g.server_hs = Some(Zeroizing::new(arr)),
            "CLIENT_TRAFFIC_SECRET_0" => g.client_app = Some(Zeroizing::new(arr)),
            "SERVER_TRAFFIC_SECRET_0" => g.server_app = Some(Zeroizing::new(arr)),
            _ => {}
        }
    }

    fn will_log(&self, label: &str) -> bool {
        matches!(
            label,
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
                | "SERVER_HANDSHAKE_TRAFFIC_SECRET"
                | "CLIENT_TRAFFIC_SECRET_0"
                | "SERVER_TRAFFIC_SECRET_0"
        )
    }
}

/// Stateful pure-Rust TLS 1.3 QUIC handshake driver paired with a [`quic_core::Connection`].
pub struct TlsSession {
    role: Role,
    version: QuicVersion,
    tls: QuicTlsConnection,
    secrets: Arc<SecretCapture>,
    write_level: CryptoLevel,
    pending_tx: [VecDeque<u8>; 3],
    hs_keys_installed: bool,
    app_keys_installed: bool,
    peer_params_applied: bool,
    confirmed: bool,
}

impl fmt::Debug for TlsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSession")
            .field("role", &self.role)
            .field("version", &self.version)
            .field("write_level", &self.write_level)
            .field("hs_keys_installed", &self.hs_keys_installed)
            .field("app_keys_installed", &self.app_keys_installed)
            .field("confirmed", &self.confirmed)
            .finish()
    }
}

impl TlsSession {
    /// Creates a new client TLS 1.3 QUIC session and queues the initial `ClientHello`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if transport parameter encoding or `rustls` initialization fails.
    pub fn new_client(
        config: &ClientConfig,
        version: QuicVersion,
        server_name: ServerName<'static>,
        local_params: TransportParameters,
    ) -> Result<Self, TlsError> {
        let secrets = Arc::new(SecretCapture::new());
        let mut cfg = config.clone();
        cfg.key_log = secrets.clone();

        let mut tp_buf = [0u8; 256];
        let tp_len = local_params.encode(&mut tp_buf)?;

        let client = ClientConnection::new(
            Arc::new(cfg),
            map_quic_version(version),
            server_name,
            tp_buf[..tp_len].to_vec(),
        )
        .map_err(|error| TlsError::Rustls { error, alert: None })?;

        let mut session = Self {
            role: Role::Client,
            version,
            tls: QuicTlsConnection::Client(client),
            secrets,
            write_level: CryptoLevel::Initial,
            pending_tx: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            hs_keys_installed: false,
            app_keys_installed: false,
            peer_params_applied: false,
            confirmed: false,
        };
        session.drain_tls_write_queue(None::<&mut Connection<1, 1>>)?;
        Ok(session)
    }

    /// Creates a new server TLS 1.3 QUIC session ready to receive the client's `ClientHello`.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if transport parameter encoding or `rustls` initialization fails.
    pub fn new_server(
        config: &ServerConfig,
        version: QuicVersion,
        local_params: TransportParameters,
    ) -> Result<Self, TlsError> {
        let secrets = Arc::new(SecretCapture::new());
        let mut cfg = config.clone();
        cfg.key_log = secrets.clone();

        let mut tp_buf = [0u8; 256];
        let tp_len = local_params.encode(&mut tp_buf)?;

        let server = ServerConnection::new(
            Arc::new(cfg),
            map_quic_version(version),
            tp_buf[..tp_len].to_vec(),
        )
        .map_err(|error| TlsError::Rustls { error, alert: None })?;

        Ok(Self {
            role: Role::Server,
            version,
            tls: QuicTlsConnection::Server(server),
            secrets,
            write_level: CryptoLevel::Initial,
            pending_tx: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            hs_keys_installed: false,
            app_keys_installed: false,
            peer_params_applied: false,
            confirmed: false,
        })
    }

    /// Drives the TLS 1.3 handshake state machine against `conn`:
    /// - Streams pending outbound TLS bytes into `conn.write_crypto` (handling arbitrary-size
    ///   post-quantum `ClientHello` and certificate chains across fixed `#![no_std]` windows).
    /// - Reads incoming reassembled `CRYPTO` bytes from `conn.read_crypto` into `rustls::quic`.
    /// - Installs Handshake and 1-RTT traffic secrets into `conn` as soon as `rustls` derives them.
    /// - Decodes and applies peer QUIC [`TransportParameters`].
    /// - Confirms the handshake on the server once client `Finished` is verified.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] on TLS alert/verification failure or protocol error.
    pub fn drive<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<HandshakeStatus, TlsError> {
        self.flush_pending_to_conn(conn)?;

        let mut scratch = [0u8; 512];
        for level in [
            CryptoLevel::Initial,
            CryptoLevel::Handshake,
            CryptoLevel::ApplicationData,
        ] {
            loop {
                let n = conn.read_crypto(level, &mut scratch);
                if n == 0 {
                    break;
                }
                if let Err(error) = self.tls.read_hs(&scratch[..n]) {
                    let alert = self.tls.alert().map(u8::from);
                    return Err(TlsError::Rustls { error, alert });
                }
                self.drain_tls_write_queue(Some(conn))?;
                self.flush_pending_to_conn(conn)?;
            }
        }

        // Also apply peer transport parameters as soon as rustls exposes them.
        self.maybe_apply_peer_params(conn)?;

        if !self.tls.is_handshaking() && self.app_keys_installed {
            if matches!(self.role, Role::Server) && !self.confirmed {
                conn.confirm_handshake()?;
                self.confirmed = true;
            }
            return Ok(HandshakeStatus::Complete);
        }

        Ok(HandshakeStatus::InProgress)
    }

    /// Returns the negotiated ALPN protocol bytes (e.g., `b"h3"`), once available.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    /// Returns the negotiated [`CipherSuite`], once selected by TLS 1.3.
    #[must_use]
    pub fn negotiated_suite(&self) -> Option<CipherSuite> {
        let cs = self.tls.negotiated_cipher_suite()?;
        match cs.suite() {
            RustlsCipherSuite::TLS13_AES_128_GCM_SHA256 => Some(CipherSuite::Aes128GcmSha256),
            RustlsCipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
                Some(CipherSuite::ChaCha20Poly1305Sha256)
            }
            _ => None,
        }
    }

    /// Returns `true` if TLS handshaking has completed.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.tls.is_handshaking() && self.app_keys_installed
    }

    fn drain_tls_write_queue<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        mut conn: Option<&mut Connection<MAX_PATHS, MAX_INFLIGHT>>,
    ) -> Result<(), TlsError> {
        loop {
            let mut out = Vec::new();
            let key_change = self.tls.write_hs(&mut out);
            if !out.is_empty() {
                self.pending_tx[self.write_level.index()].extend(out);
            }
            match key_change {
                Some(KeyChange::Handshake { .. }) => {
                    if !self.hs_keys_installed {
                        let suite = self
                            .negotiated_suite()
                            .ok_or(TlsError::UnsupportedCipherSuite)?;
                        let (c_secret, s_secret) = self
                            .secrets
                            .take_handshake()
                            .ok_or(TlsError::MissingTrafficSecrets)?;
                        let (tx_secret, rx_secret) = match self.role {
                            Role::Client => (c_secret, s_secret),
                            Role::Server => (s_secret, c_secret),
                        };
                        let tx_keys = tx_secret
                            .derive_key_set(self.version, suite)
                            .map_err(CoreError::from)?;
                        let rx_keys = rx_secret
                            .derive_key_set(self.version, suite)
                            .map_err(CoreError::from)?;
                        if let Some(c) = conn.as_deref_mut() {
                            c.install_handshake_keys(tx_keys, rx_keys)?;
                        }
                        self.hs_keys_installed = true;
                    }
                    self.write_level = CryptoLevel::Handshake;
                }
                Some(KeyChange::OneRtt { .. }) => {
                    if !self.app_keys_installed {
                        let suite = self
                            .negotiated_suite()
                            .ok_or(TlsError::UnsupportedCipherSuite)?;
                        let (c_secret, s_secret) = self
                            .secrets
                            .take_application()
                            .ok_or(TlsError::MissingTrafficSecrets)?;
                        let (tx_secret, rx_secret) = match self.role {
                            Role::Client => (c_secret, s_secret),
                            Role::Server => (s_secret, c_secret),
                        };
                        if let Some(c) = conn.as_deref_mut() {
                            c.install_application_secrets(suite, tx_secret, rx_secret)?;
                        }
                        self.app_keys_installed = true;
                    }
                    self.write_level = CryptoLevel::ApplicationData;
                }
                None => break,
            }
        }
        Ok(())
    }

    fn flush_pending_to_conn<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), TlsError> {
        for level in [
            CryptoLevel::Initial,
            CryptoLevel::Handshake,
            CryptoLevel::ApplicationData,
        ] {
            let queue = &mut self.pending_tx[level.index()];
            while !queue.is_empty() {
                let (head, _) = queue.as_slices();
                if head.is_empty() {
                    queue.make_contiguous();
                    continue;
                }
                let accepted = conn.write_crypto(level, head)?;
                if accepted == 0 {
                    break;
                }
                queue.drain(..accepted);
            }
        }
        Ok(())
    }

    fn maybe_apply_peer_params<const MAX_PATHS: usize, const MAX_INFLIGHT: usize>(
        &mut self,
        conn: &mut Connection<MAX_PATHS, MAX_INFLIGHT>,
    ) -> Result<(), TlsError> {
        if self.peer_params_applied {
            return Ok(());
        }
        if let Some(raw) = self.tls.quic_transport_parameters() {
            let params = TransportParameters::decode(raw)
                .map_err(|_| TlsError::InvalidTransportParameters)?;
            conn.apply_peer_transport_params(params)?;
            self.peer_params_applied = true;
        }
        Ok(())
    }
}

const fn map_quic_version(v: QuicVersion) -> RustlsQuicVersion {
    match v {
        QuicVersion::V1 => RustlsQuicVersion::V1,
        QuicVersion::V2 => RustlsQuicVersion::V2,
    }
}
