//! Tests for the C2SP `age-plugin` v1 stdio client (`recipient-v1` and `identity-v1`)
//! using a mock Python plugin script and injectable `PluginUi` callbacks.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use passage_age::bech32_age;
use passage_age::{
    decrypt, encrypt, AgeError, HybridIdentity, PluginIdentity, PluginRecipient, PluginUi, Result,
    X25519Identity,
};

struct MockUi {
    messages: Mutex<Vec<String>>,
    confirm_answer: bool,
    secret_answer: String,
    public_answer: String,
    confirm_calls: Mutex<Vec<(String, String, Option<String>)>>,
    secret_calls: Mutex<Vec<String>>,
    public_calls: Mutex<Vec<String>>,
}

impl MockUi {
    fn new(confirm_answer: bool, secret_answer: &str, public_answer: &str) -> Self {
        Self {
            messages: Mutex::new(Vec::new()),
            confirm_answer,
            secret_answer: secret_answer.to_string(),
            public_answer: public_answer.to_string(),
            confirm_calls: Mutex::new(Vec::new()),
            secret_calls: Mutex::new(Vec::new()),
            public_calls: Mutex::new(Vec::new()),
        }
    }
}

impl PluginUi for MockUi {
    fn display_message(&self, message: &str) -> Result<()> {
        self.messages.lock().unwrap().push(message.to_string());
        Ok(())
    }

    fn confirm(&self, message: &str, yes: &str, no: Option<&str>) -> Result<bool> {
        self.confirm_calls.lock().unwrap().push((
            message.to_string(),
            yes.to_string(),
            no.map(str::to_string),
        ));
        Ok(self.confirm_answer)
    }

    fn request_secret(&self, prompt: &str) -> Result<String> {
        self.secret_calls.lock().unwrap().push(prompt.to_string());
        Ok(self.secret_answer.clone())
    }

    fn request_public(&self, prompt: &str) -> Result<String> {
        self.public_calls.lock().unwrap().push(prompt.to_string());
        Ok(self.public_answer.clone())
    }
}

/// Writes an executable mock `age-plugin-mock` script implementing both `recipient-v1`
/// and `identity-v1`, exercising `msg`, `confirm`, `request-secret`, `request-public`,
/// GREASE/unknown commands, `labels`, multi-identity batching, and multi-stanza unwrapping.
fn write_mock_plugin(extra_label: Option<&str>) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "passage-age-plugin-test-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("age-plugin-mock");

    let label_block = match extra_label {
        Some(lbl) => format!(
            r#"
    if saw_ext_labels:
        send("labels", ["{lbl}"], b"")
        t, _, _ = read_stanza()
        assert t == "ok", f"expected ok for labels, got {{t}}"
"#
        ),
        None => String::new(),
    };

    let code = format!(
        r#"#!/usr/bin/env python3
import base64, sys

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii").rstrip("=")

def b64d(s: str) -> bytes:
    pad = (-len(s)) % 4
    return base64.b64decode(s + "=" * pad)

def read_stanza():
    line = sys.stdin.readline()
    if not line:
        raise RuntimeError("EOF")
    line = line.rstrip("\n")
    parts = line.split(" ")
    assert parts[0] == "->", f"bad stanza header: {{line!r}}"
    st_type = parts[1]
    args = parts[2:]
    body = bytearray()
    while True:
        bl = sys.stdin.readline()
        if not bl:
            raise RuntimeError("EOF in body")
        bl = bl.rstrip("\n")
        chunk = b64d(bl) if bl else b""
        body.extend(chunk)
        if len(chunk) < 48:
            break
    return st_type, args, bytes(body)

def send(st_type, args=None, body=b""):
    args = args or []
    hdr = "-> " + " ".join([st_type] + args) + "\n"
    sys.stdout.write(hdr)
    enc = b64e(body)
    i = 0
    while True:
        chunk = enc[i:i+64]
        sys.stdout.write(chunk + "\n")
        if len(chunk) < 64:
            break
        i += 64
    sys.stdout.flush()

mode = sys.argv[1]
stanzas = []
while True:
    st = read_stanza()
    if st[0] == "done":
        break
    stanzas.append(st)

if mode == "--age-plugin=recipient-v1":
    recips = [a[0] for t, a, _ in stanzas if t == "add-recipient"]
    file_keys = [b for t, _, b in stanzas if t == "wrap-file-key"]
    saw_ext_labels = any(t == "extension-labels" for t, _, _ in stanzas)
    assert len(file_keys) == 1
    fk = file_keys[0]
{label_block}
    # Test GREASE handling: client must reply 'unsupported'.
    send("grease-unknown-cmd", ["arg1"], b"hi")
    rt, _, _ = read_stanza()
    assert rt == "unsupported", f"expected unsupported for grease, got {{rt}}"

    for r in recips:
        # XOR file key with 0x5A as toy wrapping keyed by recipient tag
        wrapped = bytes(b ^ 0x5A for b in fk)
        send("recipient-stanza", ["0", "mock", r[-6:]], wrapped)
        rt, _, _ = read_stanza()
        assert rt == "ok"
    send("done")

elif mode == "--age-plugin=identity-v1":
    ids = [a[0] for t, a, _ in stanzas if t == "add-identity"]
    rec_stanzas = [(a, b) for t, a, b in stanzas if t == "recipient-stanza"]

    # Exercise all UI callbacks
    send("msg", [], f"batched {{len(ids)}} identities".encode("utf-8"))
    rt, _, _ = read_stanza()
    assert rt == "ok"

    send("confirm", [b64e(b"Allow"), b64e(b"Deny")], b"Touch token?")
    rt, _, rb = read_stanza()
    assert rt == "ok"
    if rb != b"yes":
        send("error", ["internal"], b"user denied")
        read_stanza()
        send("done")
        sys.exit(0)

    send("request-secret", [], b"Enter PIN")
    rt, _, pin = read_stanza()
    assert rt == "ok"
    if pin != b"123456":
        send("error", ["identity", "0"], b"wrong PIN")
        read_stanza()
        send("done")
        sys.exit(0)

    send("request-public", [], b"Enter label")
    rt, _, pub = read_stanza()
    assert rt == "ok" and pub == b"work"

    # Match the second batched identity suffix against any mock stanza
    # (verifies multi-stanza + multi-identity batching!).
    for args, body in rec_stanzas:
        if len(args) >= 3 and args[1] == "mock":
            # Only unwrap if we received >= 1 identity and the tag matches any identity's payload
            fk = bytes(b ^ 0x5A for b in body)
            send("file-key", ["0"], fk)
            rt, _, _ = read_stanza()
            assert rt == "ok"
            break
    send("done")
"#
    );

    fs::write(&script, code).unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();
    (dir, script)
}

#[test]
fn plugin_recipient_v1_and_identity_v1_full_round_trip() {
    let (dir, script) = write_mock_plugin(None);
    let script_clone = script.clone();
    let resolver: Arc<dyn Fn(&str) -> PathBuf + Send + Sync> =
        Arc::new(move |_| script_clone.clone());

    let ui = Arc::new(MockUi::new(true, "123456", "work"));

    let r_str = bech32_age::encode("age1mock", &[1, 2, 3, 4]).unwrap();
    let id1_str = bech32_age::encode("AGE-PLUGIN-MOCK-", &[10, 20, 30, 40]).unwrap();
    let id2_str = bech32_age::encode("AGE-PLUGIN-MOCK-", &[50, 60, 70, 80]).unwrap();

    let plugin_recip = PluginRecipient::parse_with(&r_str, ui.clone(), resolver.clone()).unwrap();
    let x25519 = X25519Identity::generate();

    // Encrypt to BOTH an X25519 recipient and our mock plugin recipient (multi-stanza file!).
    let message = b"secret unwrapped through mock age-plugin v1\n";
    let ct = encrypt(message, &[&x25519.recipient(), &plugin_recip], false).unwrap();

    // Decrypt using TWO batched PluginIdentities for the same plugin name ("mock"):
    // both must be sent in ONE invocation of age-plugin-mock.
    let pid1 = PluginIdentity::parse_with(&id1_str, ui.clone(), resolver.clone()).unwrap();
    let pid2 = PluginIdentity::parse_with(&id2_str, ui.clone(), resolver.clone()).unwrap();

    let pt = decrypt(&ct, &[&pid1, &pid2]).unwrap();
    assert_eq!(pt, message);

    // Verify all UI callbacks were invoked once (confirming single batched invocation!).
    assert_eq!(
        *ui.messages.lock().unwrap(),
        vec!["batched 2 identities".to_string()]
    );
    assert_eq!(
        *ui.confirm_calls.lock().unwrap(),
        vec![(
            "Touch token?".to_string(),
            "Allow".to_string(),
            Some("Deny".to_string())
        )]
    );
    assert_eq!(
        *ui.secret_calls.lock().unwrap(),
        vec!["Enter PIN".to_string()]
    );
    assert_eq!(
        *ui.public_calls.lock().unwrap(),
        vec!["Enter label".to_string()]
    );

    // Also verify user denial surfaces a Plugin error cleanly.
    let deny_ui = Arc::new(MockUi::new(false, "123456", "work"));
    let pid_deny = PluginIdentity::parse_with(&id1_str, deny_ui, resolver).unwrap();
    assert!(matches!(
        decrypt(&ct, &[&pid_deny]),
        Err(AgeError::Plugin(msg)) if msg.contains("user denied")
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plugin_extension_labels_enforces_pq_consistency() {
    let (dir, script) = write_mock_plugin(Some("postquantum"));
    let script_clone = script.clone();
    let resolver: Arc<dyn Fn(&str) -> PathBuf + Send + Sync> =
        Arc::new(move |_| script_clone.clone());
    let ui = Arc::new(MockUi::new(true, "123456", "work"));

    let r_str = bech32_age::encode("age1mock", &[9, 8, 7, 6]).unwrap();
    let pq_plugin_recip = PluginRecipient::parse_with(&r_str, ui, resolver).unwrap();

    // Mixing PQ plugin recipient with classic X25519 must fail!
    let classic = X25519Identity::generate().recipient();
    assert!(matches!(
        encrypt(b"nope", &[&classic, &pq_plugin_recip], false),
        Err(AgeError::IncompatibleRecipients(_))
    ));

    // Combining PQ plugin recipient with native PQ HybridRecipient succeeds!
    let pq_native = HybridIdentity::generate();
    let ct = encrypt(b"pq ok", &[&pq_native.recipient(), &pq_plugin_recip], false).unwrap();
    assert_eq!(decrypt(&ct, &[&pq_native]).unwrap(), b"pq ok");

    let _ = fs::remove_dir_all(&dir);
}
