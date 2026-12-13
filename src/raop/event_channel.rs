//! AirPlay 2 encrypted event and remote control channels.
//!
//! After initial SETUP, the client connects to the event TCP port.
//! All traffic is encrypted with ChaCha20-Poly1305 using HKDF-derived keys.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::crypto::chacha_transport::EncryptedChannel;
use crate::error::NetworkError;

/// Handle for sending commands through the event channel.
#[derive(Clone)]
pub(crate) struct EventSender {
    // Load-bearing AND the outbound channel: holding this keeps the mpsc open for
    // the connection's lifetime (stored in `RaopConnection::event_sender`), and
    // `send()` pushes events through it. Currently unwired beyond the initial
    // `updateInfo` queued at SETUP — see AP2-STATUS.md.
    #[allow(dead_code)]
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl EventSender {
    /// Create from an existing channel sender.
    pub(crate) fn from_tx(tx: mpsc::UnboundedSender<Vec<u8>>) -> Self {
        Self { tx }
    }

    /// Push an event to the controller over the encrypted AP2 event channel.
    ///
    /// Scaffolding for receiver-initiated outbound events (volume, now-playing,
    /// progress). Today only the initial `updateInfo` is sent at SETUP time via
    /// the raw channel sender; wiring this on receiver-side state changes would
    /// enable fuller AP2 event reporting. Unwired — see AP2-STATUS.md.
    #[allow(dead_code)] // unwired outbound-event API — see AP2-STATUS.md
    pub(crate) fn send(&self, data: Vec<u8>) -> Result<(), NetworkError> {
        self.tx
            .send(data)
            .map_err(|_| NetworkError::Mdns("event channel closed".into()))
    }
}

/// Remote control of an AirPlay 2 sender: MediaRemote commands sent as `POST /command` on the
/// session's event channel, as a HomePod sends its touch controls. The format follows Shairport
/// Sync (remote/remote.c) and airplay-esp32; Apple doesn't document it.
pub(crate) struct EventRemoteControl {
    sender: EventSender,
    /// The session's group (`groupUUID` of the initial SETUP): where the commands go.
    destination: Vec<u8>,
    cseq: std::sync::atomic::AtomicU32,
}

impl EventRemoteControl {
    pub(crate) fn new(sender: EventSender, group_uuid: &str) -> Self {
        Self { sender, destination: group_archive(group_uuid), cseq: std::sync::atomic::AtomicU32::new(1) }
    }

    fn post(&self, body: &plist::Dictionary) -> Result<(), NetworkError> {
        let mut plist_bytes = Vec::new();
        plist::to_writer_binary(&mut plist_bytes, body).map_err(|e| NetworkError::Mdns(format!("plist: {e}")))?;
        let cseq = self.cseq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut message = format!(
            "POST /command RTSP/1.0\r\nContent-Length: {}\r\nContent-Type: application/x-apple-binary-plist\r\nCSeq: {cseq}\r\n\r\n",
            plist_bytes.len()
        )
        .into_bytes();
        message.extend_from_slice(&plist_bytes);
        self.sender.send(message)
    }
}

/// An NSKeyedArchiver of an NSMutableArray holding the group UUID
/// (kMRMediaRemoteOptionDestinationDeviceUIDs).
fn group_archive(group_uuid: &str) -> Vec<u8> {
    use plist::{Dictionary, Uid, Value};
    let mut top = Dictionary::new();
    top.insert("root".into(), Value::Uid(Uid::new(1)));
    let mut array = Dictionary::new();
    array.insert("NS.objects".into(), Value::Array(vec![Value::Uid(Uid::new(2))]));
    array.insert("$class".into(), Value::Uid(Uid::new(3)));
    let mut class = Dictionary::new();
    class.insert("$classname".into(), Value::String("NSMutableArray".into()));
    class.insert(
        "$classes".into(),
        Value::Array(vec!["NSMutableArray".into(), "NSArray".into(), "NSObject".into()]),
    );
    let mut archive = Dictionary::new();
    archive.insert("$version".into(), Value::Integer(100_000.into()));
    archive.insert("$archiver".into(), Value::String("NSKeyedArchiver".into()));
    archive.insert("$top".into(), Value::Dictionary(top));
    archive.insert(
        "$objects".into(),
        Value::Array(vec![
            Value::String("$null".into()),
            Value::Dictionary(array),
            Value::String(group_uuid.into()),
            Value::Dictionary(class),
        ]),
    );
    let mut bytes = Vec::new();
    let _ = plist::to_writer_binary(&mut bytes, &Value::Dictionary(archive));
    bytes
}

impl crate::raop::RemoteControl for EventRemoteControl {
    fn send_command(&self, cmd: crate::raop::RemoteCommand) -> Result<(), crate::error::ShairplayError> {
        use crate::raop::RemoteCommand;
        use plist::{Dictionary, Value};
        let mut body = Dictionary::new();
        body.insert("type".into(), Value::String("sendMediaRemoteCommand".into()));
        let number = match cmd {
            RemoteCommand::Play => Some(0),
            RemoteCommand::Pause => Some(1),
            RemoteCommand::Stop => Some(3),
            RemoteCommand::NextTrack => Some(4),
            RemoteCommand::PreviousTrack => Some(5),
            RemoteCommand::SetVolume(volume) => {
                let volume = f64::from(volume.min(100)) / 100.0;
                body.insert("value".into(), Value::String("dvlc".into()));
                body.insert("volume".into(), Value::Real(volume));
                let mut params = Dictionary::new();
                params.insert("volume".into(), Value::Real(volume));
                body.insert("params".into(), Value::Dictionary(params));
                None
            }
            RemoteCommand::ToggleShuffle | RemoteCommand::ToggleRepeat => {
                return Err(crate::error::ShairplayError::Network(NetworkError::Mdns("not supported over AirPlay 2".into())));
            }
        };
        if let Some(number) = number {
            body.insert("modernMediaRemoteCommand".into(), Value::String(number.to_string()));
            let mut params = Dictionary::new();
            params.insert("kMRMediaRemoteOptionDestinationDeviceUIDs".into(), Value::Data(self.destination.clone()));
            params.insert("kMRMediaRemoteOptionSendOptionsNumber".into(), Value::Integer(0.into()));
            params.insert("kMRMediaRemoteOptionCommandID".into(), Value::String(uuid::Uuid::new_v4().to_string().to_uppercase()));
            params.insert("kMRMediaRemoteOptionIsRedirectingCommand".into(), Value::Boolean(true));
            body.insert("params".into(), Value::Dictionary(params));
        }
        tracing::info!(?cmd, "AP2: sending MediaRemote command on the event channel");
        self.post(&body).map_err(crate::error::ShairplayError::Network)
    }

    fn available_commands(&self) -> Vec<crate::raop::RemoteCommand> {
        use crate::raop::RemoteCommand;
        vec![RemoteCommand::Play, RemoteCommand::Pause, RemoteCommand::NextTrack, RemoteCommand::PreviousTrack,
             RemoteCommand::Stop, RemoteCommand::SetVolume(0)]
    }
}

/// Async event channel that accepts one encrypted TCP connection.
pub(crate) struct EventChannel;

impl EventChannel {
    /// Handle a connected event channel stream (public for use from handlers).
    pub(crate) async fn handle_stream(
        stream: TcpStream,
        channel: EncryptedChannel,
        cmd_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        Self::handle(stream, channel, cmd_rx).await;
    }

    async fn handle(
        mut stream: TcpStream,
        mut channel: EncryptedChannel,
        mut cmd_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    ) {
        let mut buf = vec![0u8; 4096];
        let mut encrypted_buf = Vec::new();
        loop {
            tokio::select! {
                result = stream.read(&mut buf) => {
                    match result {
                        Ok(0) => { debug!("Event channel closed by client"); break; }
                        Ok(n) => {
                            encrypted_buf.extend_from_slice(&buf[..n]);
                            debug!(n, "Event channel data received");
                            match channel.decrypt_ctx.decrypt(&encrypted_buf) {
                                Ok((plain, consumed)) => {
                                    if consumed > 0 { encrypted_buf.drain(..consumed); }
                                    if !plain.is_empty() {
                                        // The sender's answers to our POST /command, or its own requests.
                                        let first = String::from_utf8_lossy(&plain);
                                        tracing::info!(len = plain.len(), line = first.lines().next().unwrap_or(""), "Event channel message received");
                                    }
                                }
                                Err(e) => { warn!("Event channel decrypt error: {e}"); }
                            }
                        }
                        Err(e) => { warn!("Event channel read error: {e}"); break; }
                    }
                }
                Some(data) = cmd_rx.recv() => {
                    debug!(len = data.len(), "Sending on event channel");
                    let encrypted = match channel.encrypt_ctx.encrypt(&data) {
                        Ok(e) => e,
                        Err(e) => { warn!("Event channel encrypt error: {e}"); break; }
                    };
                    if let Err(e) = stream.write_all(&encrypted).await {
                        warn!("Event channel write error: {e}"); break;
                    }
                }
            }
        }
    }
}
