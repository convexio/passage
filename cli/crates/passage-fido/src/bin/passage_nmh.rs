//! Stateless Chrome/Trivalent Native Messaging Host bridge (`passage-nmh`).
//!
//! Security boundary for Trivalent on secureblue:
//! - Zero cryptography, zero access to `~/.passage/store` or `~/.passage/identities`.
//! - Installed into `~/.local/share/passage/passage-nmh` (`data_home_t`, executable by
//!   `trivalent_domain` under default `trivalent_exec_flatpaks=true`).
//! - Relays 4-byte-LE length-prefixed JSON frames between browser stdin/stdout and the
//!   unprivileged user session daemon at `$XDG_RUNTIME_DIR/passage/agent.sock`.

#[cfg(unix)]
fn main() {
    use std::io;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    use passage_fido::agent_socket::{default_agent_socket_path, read_nmh_frame, write_nmh_frame};

    let socket_path = std::env::var_os("PASSAGE_AGENT_SOCKET").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(default_agent_socket_path);

    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    let mut stream = match UnixStream::connect(&socket_path) {
        Ok(s) => s,
        Err(e) => {
            // If stdin has a request waiting, return a structured Native Messaging JSON error
            // so the extension can cleanly fall back to the browser's built-in authenticator.
            if let Ok(Some(req)) = read_nmh_frame(&mut stdin) {
                let req_id =
                    serde_json::from_slice::<serde_json::Value>(&req).ok().and_then(|v| v.get("requestId").and_then(|id| id.as_str()).map(ToString::to_string));
                let resp = serde_json::json!({
                    "requestId": req_id,
                    "ok": false,
                    "error": {
                        "name": "AgentUnavailable",
                        "message": format!("failed to connect to passage agent at {}: {e}", socket_path.display()),
                    }
                });
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_nmh_frame(&mut stdout, &bytes);
                }
            }
            std::process::exit(0);
        }
    };

    while let Ok(Some(frame)) = read_nmh_frame(&mut stdin) {
        if write_nmh_frame(&mut stream, &frame).is_err() {
            break;
        }
        match read_nmh_frame(&mut stream) {
            Ok(Some(resp)) => {
                if write_nmh_frame(&mut stdout, &resp).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("passage-nmh is only supported on Unix systems.");
    std::process::exit(1);
}
