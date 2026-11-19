//! TLS transport for the authenticated private network synchronization.

use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::aws_lc_rs::{self as tls_provider, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Connection, DigitallySignedStruct,
    DistinguishedName, Error, NamedGroup, ProtocolVersion, ServerConfig, ServerConnection,
    SignatureScheme, Stream,
};

use super::Hash;
use crate::memory::check_buffer_headroom;

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const FILE_TIMEOUT: Duration = Duration::from_secs(300);
pub(super) const STAGE_SESSION_TIMEOUT: Duration = Duration::from_secs(2);
const PROTOCOL: &[u8] = b"riadchain-pq-sync/3/";

pub(super) struct Identity {
    raw_key: Vec<u8>,
    tls_key: Arc<CertifiedKey>,
}

impl Identity {
    pub(super) fn from_seed(seed: &[u8; 32]) -> io::Result<Self> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(io::Error::other)?;
        let private = pair.to_pkcs8v1().map_err(io::Error::other)?;
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private.as_ref()));
        let key = tls_provider::sign::any_supported_type(&private).map_err(io::Error::other)?;
        let spki = key
            .public_key()
            .ok_or_else(|| io::Error::other("missing ML-DSA-65 subject public key"))?;
        let cert = CertificateDer::from(spki.as_ref().to_vec());
        Ok(Self {
            raw_key: pair.public_key().as_ref().to_vec(),
            tls_key: Arc::new(CertifiedKey::new(vec![cert], key)),
        })
    }

    pub(super) fn public_key(&self) -> &[u8] {
        &self.raw_key
    }
}

#[derive(Debug)]
struct PeerPin(Vec<u8>);

impl PeerPin {
    fn new(raw_key: &[u8]) -> io::Result<Self> {
        if raw_key.len() != ML_DSA_65_SIGNING.public_key_len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an ML-DSA-65 peer key",
            ));
        }
        let key = ParsedPublicKey::new(&ML_DSA_65, raw_key).map_err(io::Error::other)?;
        let spki = key.as_der().map_err(io::Error::other)?;
        Ok(Self(spki.as_ref().to_vec()))
    }

    fn verify_pin(&self, key: &CertificateDer<'_>) -> Result<(), Error> {
        if key.as_ref() != self.0 {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
    }

    fn verify_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_pin(key)?;
        if signature.scheme != SignatureScheme::ML_DSA_65 {
            return Err(Error::General("peer signature must use ML-DSA-65".into()));
        }
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(key.as_ref()),
            signature,
            &tls_provider::default_provider().signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for PeerPin {
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() || !ocsp_response.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        }
        self.verify_pin(key)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _key: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("peer sync requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for PeerPin {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        }
        self.verify_pin(key)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _key: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("peer sync requires TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_65]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

pub(super) struct Transport {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    protocol: Vec<u8>,
    connect_timeout: Duration,
}

pub(super) enum ConnectError {
    Tcp(io::Error),
    Tls(io::Error),
}

impl Transport {
    pub(super) fn new(
        genesis_pin: &Hash,
        identity: &Identity,
        expected_peer_raw: &[u8],
    ) -> io::Result<Self> {
        if identity.public_key() == expected_peer_raw {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "peer and local keys must differ",
            ));
        }
        let peer = Arc::new(PeerPin::new(expected_peer_raw)?);
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
            kx_groups: vec![kx_group::X25519MLKEM768],
            ..tls_provider::default_provider()
        });
        // ALPN binds the expected genesis to the TLS transcript. Each config
        // accepts a single exact value, so it cannot silently switch chains.
        let protocol = [PROTOCOL, genesis_pin.as_slice()].concat();
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(peer.clone())
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                identity.tls_key.clone(),
            )));
        client.alpn_protocols.push(protocol.clone());
        client.enable_sni = false;
        client.resumption = Resumption::disabled();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(peer)
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
                identity.tls_key.clone(),
            )));
        server.alpn_protocols.push(protocol.clone());
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;
        Ok(Self {
            client: Arc::new(client),
            server: Arc::new(server),
            protocol,
            connect_timeout: IO_TIMEOUT,
        })
    }

    pub(super) fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    #[cfg(test)]
    fn connect(&self, address: SocketAddr) -> io::Result<Session> {
        self.connect_for_sync(address).map_err(|error| match error {
            ConnectError::Tcp(error) | ConnectError::Tls(error) => error,
        })
    }

    pub(super) fn connect_for_sync(&self, address: SocketAddr) -> Result<Session, ConnectError> {
        self.connect_with_timeout(address, IO_TIMEOUT)
    }

    pub(super) fn connect_for_stage(&self, address: SocketAddr) -> Result<Session, ConnectError> {
        let mut session = self.connect_with_timeout(address, STAGE_SESSION_TIMEOUT)?;
        session.limit_stage_session();
        Ok(session)
    }

    fn connect_with_timeout(
        &self,
        address: SocketAddr,
        timeout: Duration,
    ) -> Result<Session, ConnectError> {
        let socket = TcpStream::connect_timeout(&address, self.connect_timeout.min(timeout))
            .map_err(ConnectError::Tcp)?;
        let name = ServerName::IpAddress(address.ip().into());
        let conn = ClientConnection::new(self.client.clone(), name)
            .map_err(|error| ConnectError::Tls(io::Error::other(error)))?;
        self.establish(Connection::Client(conn), socket, timeout)
            .map_err(ConnectError::Tls)
    }

    pub(super) fn accept(&self, socket: TcpStream) -> io::Result<Session> {
        let conn = ServerConnection::new(self.server.clone()).map_err(io::Error::other)?;
        self.establish(Connection::Server(conn), socket, IO_TIMEOUT)
    }

    fn establish(
        &self,
        mut conn: Connection,
        socket: TcpStream,
        timeout: Duration,
    ) -> io::Result<Session> {
        socket.set_nonblocking(false)?;
        socket.set_nodelay(true)?;
        let mut socket = TimedSocket {
            socket,
            deadline: Instant::now() + timeout,
        };
        while conn.is_handshaking() {
            conn.complete_io(&mut socket)?;
        }
        if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || conn
                .negotiated_key_exchange_group()
                .map(|group| group.name())
                != Some(NamedGroup::X25519MLKEM768)
            || conn.alpn_protocol() != Some(self.protocol.as_slice())
            || conn.peer_certificates().is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer did not negotiate the required TLS session",
            ));
        }
        Ok(Session {
            conn,
            socket,
            stage_deadline: None,
        })
    }
}

struct TimedSocket {
    socket: TcpStream,
    deadline: Instant,
}

impl TimedSocket {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "peer operation timed out",
            ));
        }
        Ok(remaining)
    }
}

impl Read for TimedSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(self.remaining()?.min(IO_TIMEOUT)))?;
        self.socket.read(buffer)
    }
}

impl Write for TimedSocket {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(self.remaining()?.min(IO_TIMEOUT)))?;
        self.socket.write(buffer)
    }

    fn write_vectored(&mut self, buffers: &[IoSlice<'_>]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(self.remaining()?.min(IO_TIMEOUT)))?;
        self.socket.write_vectored(buffers)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

pub(super) struct Session {
    conn: Connection,
    socket: TimedSocket,
    stage_deadline: Option<Instant>,
}

trait TlsIo: Read + Write {}
impl<T: Read + Write> TlsIo for T {}

impl Session {
    pub(super) fn limit_stage_session(&mut self) {
        self.stage_deadline = Some(Instant::now() + STAGE_SESSION_TIMEOUT);
    }

    pub(super) fn read_frame(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        self.perform(|stream| {
            let mut header = [0; 4];
            stream.read_exact(&mut header)?;
            let size = u32::from_be_bytes(header) as usize;
            if size > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer frame exceeds receive limit",
                ));
            }
            check_buffer_headroom(size).map_err(io::Error::other)?;
            let mut data = Vec::new();
            data.try_reserve_exact(size).map_err(io::Error::other)?;
            data.resize(size, 0);
            stream.read_exact(&mut data)?;
            Ok(data)
        })
    }

    pub(super) fn write_frame(&mut self, data: &[u8], limit: usize) -> io::Result<()> {
        let size = u32::try_from(data.len())
            .ok()
            .filter(|_| data.len() <= limit)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "peer frame exceeds send limit")
            })?;
        self.perform(|stream| {
            stream.write_all(&size.to_be_bytes())?;
            stream.write_all(data)?;
            stream.flush()
        })
    }

    pub(super) fn with_file_frame<T>(
        &mut self,
        size: u64,
        copy: impl FnOnce(&mut dyn Read) -> io::Result<T>,
    ) -> io::Result<T> {
        self.perform_for(FILE_TIMEOUT, |stream| {
            let mut header = [0; 4];
            stream.read_exact(&mut header)?;
            if u64::from(u32::from_be_bytes(header)) != size {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer FILE length mismatch",
                ));
            }
            let mut bounded = stream.take(size);
            let result = copy(&mut bounded)?;
            if bounded.limit() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete peer FILE",
                ));
            }
            Ok(result)
        })
    }

    pub(super) fn write_file_frame(&mut self, mut file: impl Read, size: u64) -> io::Result<()> {
        let header = u32::try_from(size).map_err(io::Error::other)?.to_be_bytes();
        self.perform_for(FILE_TIMEOUT, |stream| {
            stream.write_all(&header)?;
            if io::copy(&mut (&mut file).take(size), stream)? != size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete local FILE",
                ));
            }
            stream.flush()
        })
    }

    pub(super) fn finish(mut self) {
        self.conn.send_close_notify();
        let _ = self.perform(|stream| stream.flush());
    }

    fn perform<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn TlsIo) -> io::Result<T>,
    ) -> io::Result<T> {
        self.perform_for(IO_TIMEOUT, operation)
    }

    fn perform_for<T>(
        &mut self,
        timeout: Duration,
        operation: impl FnOnce(&mut dyn TlsIo) -> io::Result<T>,
    ) -> io::Result<T> {
        let deadline = Instant::now() + timeout;
        self.socket.deadline = self
            .stage_deadline
            .map_or(deadline, |stage| stage.min(deadline));
        match &mut self.conn {
            Connection::Client(conn) => operation(&mut Stream::new(conn, &mut self.socket)),
            Connection::Server(conn) => operation(&mut Stream::new(conn, &mut self.socket)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const PIN: Hash = [13; 48];

    #[test]
    fn authenticates_both_peers_and_limits_frames() {
        let left = Identity::from_seed(&[1; 32]).unwrap();
        let right = Identity::from_seed(&[2; 32]).unwrap();
        let server = Transport::new(&PIN, &left, right.public_key()).unwrap();
        let client = Transport::new(&PIN, &right, left.public_key()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let payload = vec![7; 128 * 1024];
        thread::scope(|scope| {
            let handle = scope.spawn(|| {
                let mut session = server.accept(listener.accept().unwrap().0).unwrap();
                assert_eq!(session.read_frame(payload.len()).unwrap(), payload);
                session.write_frame(b"verified", 8).unwrap();
                assert_eq!(
                    session.read_frame(1).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            });
            let mut session = client.connect(address).unwrap();
            session.write_frame(&payload, payload.len()).unwrap();
            assert_eq!(session.read_frame(8).unwrap(), b"verified");
            assert!(session.write_frame(b"too much", 1).is_err());
            session
                .write_frame(b"exceeds the receiver limit", 32)
                .unwrap();
            session.finish();
            handle.join().unwrap();
        });
    }

    fn rejected(server: &Transport, connect: impl FnOnce(SocketAddr) -> io::Result<Session>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::scope(|scope| {
            let handle = scope.spawn(|| server.accept(listener.accept().unwrap().0).is_err());
            let read = connect(address).and_then(|mut session| session.read_frame(16));
            assert!(handle.join().unwrap());
            assert!(read.is_err());
        });
    }

    #[test]
    fn refuses_an_unpinned_peer_wrong_genesis_and_classical_exchange() {
        let left = Identity::from_seed(&[1; 32]).unwrap();
        let right = Identity::from_seed(&[2; 32]).unwrap();
        let unpinned = Identity::from_seed(&[3; 32]).unwrap();
        let server = Transport::new(&PIN, &left, right.public_key()).unwrap();

        let wrong_client = Transport::new(&PIN, &unpinned, left.public_key()).unwrap();
        rejected(&server, |address| wrong_client.connect(address));
        let wrong_server_pin = Transport::new(&PIN, &right, unpinned.public_key()).unwrap();
        rejected(&server, |address| wrong_server_pin.connect(address));
        let wrong_genesis = Transport::new(&[14; 48], &right, left.public_key()).unwrap();
        rejected(&server, |address| wrong_genesis.connect(address));

        let provider = Arc::new(CryptoProvider {
            kx_groups: vec![kx_group::X25519],
            ..tls_provider::default_provider()
        });
        let mut classical = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PeerPin::new(left.public_key()).unwrap()))
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                right.tls_key.clone(),
            )));
        classical.alpn_protocols = vec![server.protocol.clone()];
        rejected(&server, |address| {
            let name = ServerName::IpAddress(address.ip().into());
            let conn = ClientConnection::new(Arc::new(classical), name).unwrap();
            let socket = TcpStream::connect(address)?;
            server.establish(Connection::Client(conn), socket, IO_TIMEOUT)
        });
    }
}
