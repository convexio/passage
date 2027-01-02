//! Privileged descriptor-locked `/dev/uhid` broker for Passage.
//!
//! Security model (designed for secureblue / Fedora Atomic):
//! - Runs as a minimal locked-down root systemd service with access to `/dev/uhid` ONLY.
//! - Zero cryptography, zero access to user password stores or age identities.
//! - Hardcodes the 34-byte FIDO Alliance (`0xF1D0`) HID report descriptor so unprivileged user
//!   processes can NEVER inject virtual keyboards or mice via `/dev/uhid`.
//! - Creates the virtual FIDO2 HID device lazily when an authorized `passage fido daemon`
//!   connects to the Unix socket and destroys it immediately on disconnect.

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::thread;

    use clap::Parser;
    use passage_fido::broker::DEFAULT_BROKER_SOCKET;
    use passage_fido::ctaphid::HID_PACKET_SIZE;
    use passage_fido::uhid::{DEFAULT_DEVICE_NAME, UhidEvent, UhidFidoDevice, send_uhid_destroy, send_uhid_input};

    #[derive(Debug, Parser)]
    #[command(name = "passage-uhid-broker", version, about = "Hardened FIDO-only /dev/uhid broker for Passage (never allows keyboard/mouse HID descriptors)")]
    struct Args {
        /// Unix socket path to listen on
        #[arg(long, default_value = DEFAULT_BROKER_SOCKET)]
        socket: PathBuf,

        /// Path to Linux uhid character device
        #[arg(long, default_value = "/dev/uhid")]
        uhid: PathBuf,

        /// Octal socket file mode (default 0660; pair with Group=wheel or a dedicated group)
        #[arg(long, default_value = "0660")]
        socket_mode: String,

        /// Virtual HID device name reported to udev / browsers
        #[arg(long, default_value = DEFAULT_DEVICE_NAME)]
        device_name: String,
    }

    pub fn main() -> Result<(), Box<dyn std::error::Error>> {
        tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();

        let args = Args::parse();
        let mode = u32::from_str_radix(args.socket_mode.trim_start_matches('0'), 8).unwrap_or(0o660);

        if let Some(parent) = args.socket.parent() {
            fs::create_dir_all(parent)?;
        }
        if args.socket.exists() {
            let _ = fs::remove_file(&args.socket);
        }

        let listener = UnixListener::bind(&args.socket)?;
        fs::set_permissions(&args.socket, fs::Permissions::from_mode(mode))?;
        tracing::info!(socket = %args.socket.display(), uhid = %args.uhid.display(), "passage-uhid-broker listening");

        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    tracing::info!("passage fido daemon connected; creating FIDO-only virtual HID device");
                    if let Err(e) = handle_client(stream, &args.uhid, &args.device_name) {
                        tracing::warn!(error = %e, "client session ended with error");
                    } else {
                        tracing::info!("passage fido daemon disconnected; virtual HID device destroyed");
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "accept failed");
                }
            }
        }
        Ok(())
    }

    fn handle_client(stream: UnixStream, uhid_path: &Path, device_name: &str) -> Result<(), Box<dyn std::error::Error>> {
        let mut dev = UhidFidoDevice::create(uhid_path, device_name, "passage/broker0", "passage-fido")?;
        let mut uhid_writer = dev.try_clone()?;
        let mut sock_reader = stream.try_clone()?;
        let mut sock_writer = stream;

        // Daemon -> /dev/uhid (UHID_INPUT2). On client disconnect, send UHID_DESTROY immediately so
        // the kernel unblocks the reader loop below with UHID_STOP/EOF.
        let to_uhid = thread::spawn(move || {
            let mut pkt = [0u8; HID_PACKET_SIZE];
            while sock_reader.read_exact(&mut pkt).is_ok() {
                if let Err(e) = send_uhid_input(&mut uhid_writer, &pkt) {
                    tracing::debug!(error = %e, "UHID_INPUT2 write ended");
                    break;
                }
            }
            let _ = send_uhid_destroy(&mut uhid_writer);
        });

        // /dev/uhid (UHID_OUTPUT) -> Daemon
        loop {
            match dev.read_event() {
                Ok(UhidEvent::Output(pkt)) => {
                    if sock_writer.write_all(&pkt).is_err() || sock_writer.flush().is_err() {
                        break;
                    }
                }
                Ok(UhidEvent::Start) => tracing::debug!("UHID_START"),
                Ok(UhidEvent::Stop) => {
                    tracing::debug!("UHID_STOP");
                    break;
                }
                Ok(UhidEvent::Open | UhidEvent::Close | UhidEvent::Other(_)) => {}
                Err(e) => {
                    tracing::debug!(error = %e, "UHID read ended");
                    break;
                }
            }
        }

        drop(dev);
        let _ = sock_writer.shutdown(std::net::Shutdown::Both);
        let _ = to_uhid.join();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = linux::main() {
        eprintln!("passage-uhid-broker: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("passage-uhid-broker is only supported on Linux.");
    std::process::exit(1);
}
