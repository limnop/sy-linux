//! TLS (self-signed, fingerprint-pinned) + WebSocket transport and login.

use anyhow::{Result, anyhow, bail};
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use sy_proto::{Frame, PROTOCOL_VERSION};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

pub type Ws = WebSocketStream<TlsStream<TcpStream>>;

pub const MAX_MSG: usize = sy_proto::CHUNK_SIZE + 1024;

#[derive(Debug)]
struct PinVerifier {
    expected: Option<[u8; 32]>,
    seen: Mutex<Option<[u8; 32]>>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        *self.seen.lock().unwrap() = Some(fp);
        match self.expected {
            Some(e) if e != fp => Err(rustls::Error::General("server certificate fingerprint mismatch".into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.algs)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[allow(deprecated)]
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Connect TLS+WS. With `expected = None` any cert is accepted (TOFU at join);
/// returns the observed certificate fingerprint.
pub async fn connect(server: &str, expected: Option<[u8; 32]>) -> Result<(Ws, [u8; 32])> {
    let prov = provider();
    let verifier = Arc::new(PinVerifier { expected, seen: Mutex::new(None), algs: prov.signature_verification_algorithms });
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(prov))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let tcp = tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(server))
        .await
        .map_err(|_| anyhow!("connect timeout"))??;
    let _ = tcp.set_nodelay(true);
    let tls = TlsConnector::from(Arc::new(cfg)).connect(ServerName::try_from("sy-server")?.to_owned(), tcp).await?;
    let fp = verifier.seen.lock().unwrap().ok_or_else(|| anyhow!("no certificate seen"))?;
    let ws_cfg = WebSocketConfig::default().max_message_size(Some(MAX_MSG)).max_frame_size(Some(MAX_MSG));
    let (ws, _) = tokio_tungstenite::client_async_with_config(format!("wss://{server}/"), tls, Some(ws_cfg)).await?;
    Ok((ws, fp))
}

pub async fn send(ws: &mut Ws, f: &Frame) -> Result<()> {
    ws.send(Message::binary(f.encode()?)).await?;
    Ok(())
}

pub async fn recv(ws: &mut Ws) -> Result<Frame> {
    loop {
        match ws.next().await.ok_or_else(|| anyhow!("connection closed"))?? {
            Message::Binary(b) => return Ok(Frame::decode(&b)?),
            Message::Close(_) => bail!("connection closed"),
            _ => continue,
        }
    }
}

/// Send Hello and return the server's challenge nonce.
pub async fn hello(ws: &mut Ws, device: [u8; 16]) -> Result<[u8; 32]> {
    send(ws, &Frame::Hello { version: PROTOCOL_VERSION, device_id: device }).await?;
    match recv(ws).await? {
        Frame::Challenge { nonce } => Ok(nonce),
        Frame::AuthFail { reason } => bail!("{reason}"),
        _ => bail!("unexpected frame, expected Challenge"),
    }
}

pub async fn auth(ws: &mut Ws, device_token: &[u8; 32], nonce: &[u8; 32], device: [u8; 16], username: &str) -> Result<()> {
    let mac = sy_proto::crypto::auth_response_v2(device_token, nonce, &device, username);
    send(ws, &Frame::Auth { username: username.to_string(), mac }).await?;
    match recv(ws).await? {
        Frame::AuthOk => Ok(()),
        Frame::AuthFail { reason } => bail!("authentication failed: {reason}"),
        _ => bail!("unexpected frame during auth"),
    }
}

pub async fn relay_login(
    ws: &mut Ws,
    username: &str,
    device: [u8; 16],
    ticket: Vec<u8>,
    expires_unix: u64,
) -> Result<()> {
    send(
        ws,
        &Frame::RelayLogin {
            username: username.to_string(),
            device_id: device,
            ticket,
            expires_unix,
        },
    )
    .await?;
    match recv(ws).await? {
        Frame::AuthOk => Ok(()),
        Frame::AuthFail { reason } => bail!("relay login failed: {reason}"),
        _ => bail!("unexpected frame during relay login"),
    }
}

pub async fn register(ws: &mut Ws, username: &str, device_name: &str) -> Result<([u8; 32], [u8; 32], String, String)> {
    send(
        ws,
        &Frame::Register {
            username: username.to_string(),
            device_name: device_name.to_string(),
        },
    )
    .await?;
    match recv(ws).await? {
        Frame::RegisterOk { device_token, enc_key, totp_secret, otpauth_uri } => {
            Ok((device_token, enc_key, totp_secret, otpauth_uri))
        }
        Frame::AuthFail { reason } => bail!("{reason}"),
        _ => bail!("unexpected frame during register"),
    }
}

pub async fn join_circle(ws: &mut Ws, username: &str, totp_code: &str, device_name: &str) -> Result<([u8; 32], [u8; 32])> {
    send(
        ws,
        &Frame::Join {
            username: username.to_string(),
            totp_code: totp_code.to_string(),
            device_name: device_name.to_string(),
        },
    )
    .await?;
    match recv(ws).await? {
        Frame::JoinOk { device_token, enc_key } => Ok((device_token, enc_key)),
        Frame::AuthFail { reason } => bail!("{reason}"),
        _ => bail!("unexpected frame during join"),
    }
}
