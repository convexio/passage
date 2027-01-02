//! Unix-socket framing between the privileged descriptor-locked `passage-uhid-broker` and the
//! unprivileged user-space `passage fido daemon`.
//!
//! Wire protocol: fixed 64-byte CTAPHID packets in both directions over a Unix stream socket.
//! The broker creates the FIDO-only `/dev/uhid` device when a client connects and destroys it
//! automatically when the client disconnects.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::ctap2::{Ctap2Authenticator, PasskeyBackend};
use crate::ctaphid::{CMD_CBOR, CtapHidState, HID_PACKET_SIZE, HidAction, KEEPALIVE_UPNEEDED, encode_keepalive, encode_message};
use crate::uv::UserVerifier;

pub const DEFAULT_BROKER_SOCKET: &str = "/run/passage-uhid/broker.sock";
const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);

/// Connects to `passage-uhid-broker` at `socket_path` and serves CTAP2 requests until disconnected.
pub fn run_over_broker<B: PasskeyBackend, V: UserVerifier>(socket_path: &Path, auth: &mut Ctap2Authenticator<B, V>) -> io::Result<()> {
    let stream = UnixStream::connect(socket_path)?;
    let reader = stream.try_clone()?;
    let writer = Arc::new(Mutex::new(stream));
    run_packet_loop_split(reader, writer, auth)
}

/// Runs the CTAPHID/CTAP2 packet loop over a reader + shared writer, emitting periodic
/// `CTAPHID_KEEPALIVE(UPNEEDED)` packets while interactive CTAP2 commands await user verification.
pub fn run_packet_loop_split<R, W, B, V>(mut reader: R, writer: Arc<Mutex<W>>, auth: &mut Ctap2Authenticator<B, V>) -> io::Result<()>
where
    R: Read,
    W: Write + Send + 'static,
    B: PasskeyBackend,
    V: UserVerifier,
{
    let mut hid = CtapHidState::new();
    let mut pkt = [0u8; HID_PACKET_SIZE];
    loop {
        match reader.read_exact(&mut pkt) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        match hid.feed_packet(&pkt) {
            HidAction::NeedMore | HidAction::Cancel { .. } => {}
            HidAction::Reply(packets) => {
                let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                for out in packets {
                    w.write_all(&out)?;
                }
                w.flush()?;
            }
            HidAction::CborRequest { cid, payload } => {
                let interactive = matches!(payload.first().copied(), Some(0x01 | 0x02 | 0x0B));
                let stop = Arc::new(AtomicBool::new(false));
                let ka_handle = if interactive {
                    let stop_c = Arc::clone(&stop);
                    let writer_c = Arc::clone(&writer);
                    Some(thread::spawn(move || {
                        let ka = encode_keepalive(cid, KEEPALIVE_UPNEEDED);
                        while !stop_c.load(Ordering::Relaxed) {
                            {
                                let mut w = writer_c.lock().unwrap_or_else(|e| e.into_inner());
                                if w.write_all(&ka).is_err() || w.flush().is_err() {
                                    break;
                                }
                            }
                            thread::sleep(KEEPALIVE_INTERVAL);
                        }
                    }))
                } else {
                    None
                };

                let resp = auth.handle_cbor(&payload);
                stop.store(true, Ordering::Relaxed);
                if let Some(h) = ka_handle {
                    let _ = h.join();
                }

                let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                for out in encode_message(cid, CMD_CBOR, &resp) {
                    w.write_all(&out)?;
                }
                w.flush()?;
            }
        }
    }
}

/// Runs the CTAPHID/CTAP2 loop directly on `/dev/uhid` (single-process mode for dev/testing).
#[cfg(target_os = "linux")]
pub fn run_direct_uhid<B: PasskeyBackend, V: UserVerifier>(uhid_path: &Path, auth: &mut Ctap2Authenticator<B, V>) -> io::Result<()> {
    use crate::uhid::{DEFAULT_DEVICE_NAME, UhidEvent, UhidFidoDevice, send_uhid_input};

    let mut dev = UhidFidoDevice::create(uhid_path, DEFAULT_DEVICE_NAME, "passage/fido0", "passage-fido")?;
    let writer = Arc::new(Mutex::new(dev.try_clone()?));
    let mut hid = CtapHidState::new();
    loop {
        match dev.read_event()? {
            UhidEvent::Output(pkt) => match hid.feed_packet(&pkt) {
                HidAction::NeedMore | HidAction::Cancel { .. } => {}
                HidAction::Reply(packets) => {
                    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                    for out in packets {
                        send_uhid_input(&mut w, &out)?;
                    }
                }
                HidAction::CborRequest { cid, payload } => {
                    let interactive = matches!(payload.first().copied(), Some(0x01 | 0x02 | 0x0B));
                    let stop = Arc::new(AtomicBool::new(false));
                    let ka_handle = if interactive {
                        let stop_c = Arc::clone(&stop);
                        let writer_c = Arc::clone(&writer);
                        Some(thread::spawn(move || {
                            let ka = encode_keepalive(cid, KEEPALIVE_UPNEEDED);
                            while !stop_c.load(Ordering::Relaxed) {
                                {
                                    let mut w = writer_c.lock().unwrap_or_else(|e| e.into_inner());
                                    if send_uhid_input(&mut w, &ka).is_err() {
                                        break;
                                    }
                                }
                                thread::sleep(KEEPALIVE_INTERVAL);
                            }
                        }))
                    } else {
                        None
                    };

                    let resp = auth.handle_cbor(&payload);
                    stop.store(true, Ordering::Relaxed);
                    if let Some(h) = ka_handle {
                        let _ = h.join();
                    }

                    let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                    for out in encode_message(cid, CMD_CBOR, &resp) {
                        send_uhid_input(&mut w, &out)?;
                    }
                }
            },
            UhidEvent::Start | UhidEvent::Stop | UhidEvent::Open | UhidEvent::Close | UhidEvent::Other(_) => {}
        }
    }
}
