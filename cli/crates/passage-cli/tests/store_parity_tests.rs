use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use passage_age::{
    decrypt, parse_identities_file, AgeIdentity, AgeRecipient, HybridIdentity, SoftwareTagKey,
    TagIdentity, X25519Identity,
};
use tempfile::TempDir;

fn passage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_passage"))
}

struct TestEnv {
    _tmp: TempDir,
    home: PathBuf,
    store_dir: PathBuf,
    identities_file: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let store_dir = home.join(".passage/store");
        let identities_file = home.join(".passage/identities");
        Self {
            _tmp: tmp,
            home,
            store_dir,
            identities_file,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(passage_bin());
        c.args(args)
            .env("HOME", &self.home)
            .env("PASSAGE_DIR", &self.store_dir)
            .env("PASSAGE_IDENTITIES_FILE", &self.identities_file)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .env("NO_COLOR", "1")
            .env_remove("PASSAGE_AGE")
            .env_remove("PASSAGE_RECIPIENTS")
            .env_remove("PASSAGE_RECIPIENTS_FILE");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "passage {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn run_with_stdin(&self, args: &[&str], stdin_data: &str) -> Output {
        let mut child = self
            .cmd(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_data.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

#[test]
fn unconfigured_host_commands_work_without_identity_or_store() {
    let env = TestEnv::new();
    assert!(!env.identities_file.exists());
    assert!(!env.store_dir.exists());

    let ver = env.run_ok(&["version"]);
    assert!(ver.contains("passage"));

    let help = env.run_ok(&["--help"]);
    assert!(help.contains("ask"));
    assert!(help.contains("pair"));

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let comp = env.run_ok(&["completions", shell]);
        assert!(comp.contains("passage"));
    }

    let man_dir = env.home.join("man");
    env.run_ok(&["mangen", man_dir.to_str().unwrap()]);
    assert!(man_dir.join("passage.1").is_file());
    assert!(man_dir.join("passage-ask.1").is_file());
}

#[test]
fn full_store_lifecycle_pq_and_hardware_tag_recipient() {
    let env = TestEnv::new();

    // 1. Init PQ store with recovery key
    let init_out = env.run_ok(&["init", "--recovery"]);
    assert!(init_out.contains("post-quantum"));
    assert!(init_out.contains("AGE-SECRET-KEY-PQ-1"));
    assert!(env.identities_file.is_file());
    assert!(env.store_dir.join(".age-recipients").is_file());
    assert!(env.store_dir.join(".git").is_dir());
    assert!(env.store_dir.join(".gitattributes").is_file());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&env.identities_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Refuses double init
    assert!(!env.run(&["init"]).status.success());

    // 2. Insert single-line (-e) and multiline (-m)
    let out = env.run_with_stdin(&["insert", "-e", "email/work"], "hunter2\n");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let multi = "super-secret-pw\nusername: alice\notpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30\n";
    let out = env.run_with_stdin(&["insert", "-m", "dev/github"], multi);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // 3. Show (explicit + implicit default command)
    assert_eq!(env.run_ok(&["show", "email/work"]), "hunter2\n");
    assert_eq!(env.run_ok(&["email/work"]), "hunter2\n");
    assert_eq!(env.run_ok(&["dev/github"]), multi);

    // QR output for line 1
    let qr_out = env.run_ok(&["show", "-q1", "email/work"]);
    assert!(qr_out.contains("##"));

    // 4. ls / implicit tree listing / find
    let tree_all = env.run_ok(&[]);
    assert!(tree_all.contains("Passage"));
    assert!(tree_all.contains("email"));
    assert!(tree_all.contains("work"));
    assert!(tree_all.contains("github"));

    let tree_sub = env.run_ok(&["ls", "dev"]);
    assert!(tree_sub.contains("dev"));
    assert!(tree_sub.contains("github"));
    assert!(!tree_sub.contains("work"));

    let found = env.run_ok(&["find", "GIT"]);
    assert!(found.contains("Search Terms: GIT"));
    assert!(found.contains("github"));
    assert!(!found.contains("work"));

    // 5. Grep (-i, -n, -l)
    let grep_out = env.run_ok(&["grep", "-i", "ALICE"]);
    assert!(grep_out.contains("dev/github:"));
    assert!(grep_out.contains("username: alice"));

    let grep_files = env.run_ok(&["grep", "-l", "hunter2"]);
    assert_eq!(grep_files.trim(), "email/work");

    // 6. OTP command
    let otp_code = env.run_ok(&["otp", "dev/github"]);
    let code = otp_code.trim();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));

    // Also test otp_secret: field format
    let otp_fields = "pw123\notp_secret: JBSWY3DPEHPK3PXP\notp_digits: 8\n";
    let out = env.run_with_stdin(&["insert", "-m", "dev/otp-field"], otp_fields);
    assert!(out.status.success());
    let code8 = env.run_ok(&["otp", "dev/otp-field"]);
    assert_eq!(code8.trim().len(), 8);

    // 7. Generate (alnum, in-place preserving metadata, and diceware --words)
    let gen_out = env.run_ok(&["generate", "-n", "api/token", "32"]);
    assert!(gen_out.contains("The generated password for api/token is:"));
    let api_val = env.run_ok(&["show", "api/token"]);
    let api_pw = api_val.trim();
    assert_eq!(api_pw.len(), 32);
    assert!(api_pw.chars().all(|c| c.is_ascii_alphanumeric()));

    // In-place replaces only line 1 of dev/github
    env.run_ok(&["generate", "-i", "-n", "dev/github", "20"]);
    let after_inplace = env.run_ok(&["show", "dev/github"]);
    let lines: Vec<&str> = after_inplace.lines().collect();
    assert_eq!(lines[0].len(), 20);
    assert_ne!(lines[0], "super-secret-pw");
    assert_eq!(lines[1], "username: alice");

    // Diceware words
    env.run_ok(&["generate", "--words", "5", "passphrase/main"]);
    let phrase = env.run_ok(&["show", "passphrase/main"]);
    assert_eq!(phrase.trim().split('-').count(), 5);

    // 8. Recipients ls/check/add (including age1tagpq1... hardware recipient!) + reencrypt
    let check_out = env.run_ok(&["recipients", "check"]);
    assert!(check_out.contains("post-quantum"));

    // Reject mixing classic X25519 recipient into PQ store!
    let classic_id = X25519Identity::generate();
    let mix_out = env.run(&["recipients", "add", &classic_id.recipient().encoded()]);
    assert!(!mix_out.status.success());

    // Add simulated iPhone Secure Enclave PQ recipient (age1tagpq1...) and re-encrypt!
    let phone_identity = TagIdentity::new(SoftwareTagKey::generate(true));
    let phone_recip = phone_identity.post_quantum_recipient().unwrap().encoded();
    assert!(phone_recip.starts_with("age1tagpq1"));
    env.run_ok(&[
        "recipients",
        "add",
        "--comment",
        "Test iPhone (Passage)",
        "--reencrypt",
        &phone_recip,
    ]);

    let ls_recips = env.run_ok(&["recipients", "ls"]);
    assert!(ls_recips.contains("[tag-pq]"));
    assert!(ls_recips.contains("Test iPhone (Passage)"));

    // Verify phone's TagIdentity can decrypt the re-encrypted file directly!
    let ct = fs::read(env.store_dir.join("email/work.age")).unwrap();
    let pt = decrypt(&ct, &[&phone_identity as &dyn AgeIdentity]).unwrap();
    assert_eq!(pt, b"hunter2\n");

    // 9. mv / cp + selective reencrypt into subfolder with separate .age-recipients
    let sub_id = HybridIdentity::generate();
    let sub_dir = env.store_dir.join("shared");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::write(
        sub_dir.join(".age-recipients"),
        format!("{}\n", sub_id.recipient().encoded()),
    )
    .unwrap();

    env.run_ok(&["cp", "email/work", "shared/work-copy"]);
    let sub_ct = fs::read(sub_dir.join("work-copy.age")).unwrap();
    let sub_pt = decrypt(&sub_ct, &[&sub_id as &dyn AgeIdentity]).unwrap();
    assert_eq!(sub_pt, b"hunter2\n");

    env.run_ok(&["mv", "email/work", "email/work-renamed"]);
    assert!(!env.store_dir.join("email/work.age").exists());
    assert_eq!(env.run_ok(&["show", "email/work-renamed"]), "hunter2\n");

    // 10. rm (file, refuse dir without -r, delete dir with -r, prune empty parent)
    assert!(!env.run(&["rm", "-f", "email"]).status.success());
    env.run_ok(&["rm", "-f", "email/work-renamed"]);
    assert!(!env.store_dir.join("email").exists()); // empty parent pruned!
    env.run_ok(&["rm", "-r", "-f", "shared"]);
    assert!(!env.store_dir.join("shared").exists());

    // 11. git passthrough
    let git_log = env.run_ok(&["git", "log", "--oneline"]);
    assert!(git_log.lines().count() >= 5);

    // 12. Sneaky path checks
    for bad in ["..", "../outside", "a/../b", "foo/.."] {
        let out = env.run(&["show", bad]);
        assert!(!out.status.success(), "expected failure for sneaky path {bad}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("sneaky path"), "stderr was: {stderr}");
    }
}

#[test]
fn classic_store_and_edit_command() {
    let env = TestEnv::new();
    let init_out = env.run_ok(&["init", "--classic", "--no-git"]);
    assert!(init_out.contains("classic X25519"));
    assert!(!env.store_dir.join(".git").exists());

    // Verify identities file has classic key
    let ids = parse_identities_file(&fs::read_to_string(&env.identities_file).unwrap()).unwrap();
    assert_eq!(ids.len(), 1);

    // Create a tiny shell script acting as $EDITOR
    let editor_script = env.home.join("fake-editor.sh");
    fs::write(
        &editor_script,
        "#!/bin/sh\nprintf 'edited-secret\\nline2\\n' > \"$1\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&editor_script, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let out = env
        .cmd(&["edit", "notes/secret"])
        .env("EDITOR", &editor_script)
        .env_remove("VISUAL")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "edit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(env.run_ok(&["show", "notes/secret"]), "edited-secret\nline2\n");

    // Re-running same editor makes no change -> prints "Password unchanged."
    let out2 = env
        .cmd(&["edit", "notes/secret"])
        .env("EDITOR", &editor_script)
        .env_remove("VISUAL")
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stderr).contains("Password unchanged."));
    let _ = Path::new(&editor_script);
}
