use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

fn passage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_passage"))
}

struct MultiStoreEnv {
    _tmp: TempDir,
    home: PathBuf,
    config_file: PathBuf,
    identities_file: PathBuf,
}

impl MultiStoreEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let config_file = home.join(".config/passage/stores.toml");
        let identities_file = home.join(".passage/identities");
        Self {
            _tmp: tmp,
            home,
            config_file,
            identities_file,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(passage_bin());
        c.args(args)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .env("NO_COLOR", "1")
            .env_remove("PASSAGE_DIR")
            .env_remove("PASSAGE_STORE")
            .env_remove("PASSAGE_CONFIG_FILE")
            .env_remove("PASSAGE_IDENTITIES_FILE")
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
fn rustls_prefers_x25519_mlkem768_post_quantum_kex() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let first = provider
        .kx_groups
        .first()
        .expect("aws-lc-rs provider must expose key exchange groups");
    assert_eq!(
        first.name(),
        rustls::NamedGroup::X25519MLKEM768,
        "rustls aws-lc-rs provider must prefer X25519MLKEM768 (prefer-post-quantum feature)"
    );
}

#[test]
fn multi_store_profiles_switch_default_flag_env_and_passage_dir() {
    let env = MultiStoreEnv::new();

    // Initially no stores.toml exists.
    let empty_ls = env.run_ok(&["stores"]);
    assert!(empty_ls.contains("No stores configured"));

    // Register two stores using ~/... paths.
    env.run_ok(&["stores", "add", "personal", "~/stores/personal"]);
    env.run_ok(&["stores", "add", "convexio", "~/stores/convexio"]);
    assert!(env.config_file.is_file());

    // First added store becomes default automatically.
    let ls_out = env.run_ok(&["stores", "ls"]);
    assert!(ls_out.contains("* personal"));
    assert!(ls_out.contains("  convexio"));

    // Initialize both stores (sharing default ~/.passage/identities).
    env.run_ok(&["init"]);
    env.run_ok(&["-s", "convexio", "init"]);
    assert!(env.identities_file.is_file());
    assert!(env.home.join("stores/personal/.age-recipients").is_file());
    assert!(env.home.join("stores/convexio/.age-recipients").is_file());

    // Insert distinct secrets into personal (default) and convexio (-s).
    let out = env.run_with_stdin(&["insert", "-m", "github/enno"], "personal-secret\n");
    assert!(out.status.success());

    let out = env.run_with_stdin(
        &["-s", "convexio", "insert", "-m", "team/forgejo"],
        "team-secret\notpauth://totp/Convexio:admin?secret=JBSWY3DPEHPK3PXP&issuer=Convexio\n",
    );
    assert!(out.status.success());

    // Default store resolves personal via implicit show.
    assert_eq!(env.run_ok(&["github/enno"]).trim(), "personal-secret");
    assert!(!env.run(&["team/forgejo"]).status.success());

    // Explicit -s / --store selects convexio across implicit show, otp, ls, and git.
    assert_eq!(
        env.run_ok(&["-s", "convexio", "team/forgejo"])
            .lines()
            .next()
            .unwrap(),
        "team-secret"
    );
    assert_eq!(
        env.run_ok(&["--store=convexio", "show", "team/forgejo"])
            .lines()
            .next()
            .unwrap(),
        "team-secret"
    );
    assert_eq!(
        env.run_ok(&["show", "-s", "convexio", "team/forgejo"])
            .lines()
            .next()
            .unwrap(),
        "team-secret"
    );

    let otp_code = env.run_ok(&["-s", "convexio", "otp", "team/forgejo"]);
    assert_eq!(otp_code.trim().len(), 6);
    assert!(otp_code.trim().chars().all(|c| c.is_ascii_digit()));

    let tree_out = env.run_ok(&["-s", "convexio"]);
    assert!(tree_out.contains("forgejo"));
    assert!(!tree_out.contains("enno"));

    let git_out = env.run_ok(&["-s", "convexio", "git", "status", "-s"]);
    assert!(git_out.trim().is_empty());

    // PASSAGE_STORE env var selects convexio without -s.
    let env_selected = env
        .cmd(&["team/forgejo"])
        .env("PASSAGE_STORE", "convexio")
        .output()
        .unwrap();
    assert!(env_selected.status.success());
    assert!(String::from_utf8_lossy(&env_selected.stdout).starts_with("team-secret"));

    // PASSAGE_DIR takes precedence over PASSAGE_STORE and default (backward-compatible),
    // while explicit -s overrides PASSAGE_DIR.
    let dir_override = env
        .cmd(&["github/enno"])
        .env("PASSAGE_STORE", "convexio")
        .env("PASSAGE_DIR", env.home.join("stores/personal"))
        .output()
        .unwrap();
    assert!(dir_override.status.success());
    assert_eq!(
        String::from_utf8_lossy(&dir_override.stdout).trim(),
        "personal-secret"
    );

    let flag_beats_dir = env
        .cmd(&["-s", "convexio", "team/forgejo"])
        .env("PASSAGE_DIR", env.home.join("stores/personal"))
        .output()
        .unwrap();
    assert!(flag_beats_dir.status.success());
    assert!(String::from_utf8_lossy(&flag_beats_dir.stdout).starts_with("team-secret"));

    // Switch default store to convexio.
    env.run_ok(&["stores", "default", "convexio"]);
    assert!(env.run_ok(&["team/forgejo"]).starts_with("team-secret"));

    // Unknown store produces clear error listing configured stores.
    let unknown = env.run(&["-s", "nonexistent", "ls"]);
    assert!(!unknown.status.success());
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(stderr.contains("nonexistent"));
    assert!(stderr.contains("convexio"));
    assert!(stderr.contains("personal"));

    // Remove store from config does not delete files on disk.
    env.run_ok(&["stores", "rm", "convexio"]);
    assert!(env.home.join("stores/convexio/.age-recipients").is_file());
    let ls_after = env.run_ok(&["stores", "ls"]);
    assert!(ls_after.contains("* personal"));
    assert!(!ls_after.contains("convexio"));
}

#[test]
fn store_profile_identities_override_ambient_env_var() {
    let env = MultiStoreEnv::new();
    let team_id = env.home.join(".passage/identities.team");

    env.run_ok(&[
        "stores",
        "add",
        "personal",
        "~/stores/personal",
        "--identities",
        "~/.passage/identities",
        "--default",
    ]);
    env.run_ok(&[
        "stores",
        "add",
        "team",
        "~/stores/team",
        "--identities",
        "~/.passage/identities.team",
    ]);

    env.run_ok(&["init"]);
    env.run_ok(&["-s", "team", "init"]);
    assert!(team_id.is_file());

    let out = env.run_with_stdin(&["-s", "team", "insert", "-m", "ops/db"], "team-only\n");
    assert!(out.status.success());

    // Even when a user's shell exports PASSAGE_DIR and PASSAGE_IDENTITIES_FILE for
    // their legacy personal store, `-s team` must use the team profile's identities_file.
    let show = env
        .cmd(&["-s", "team", "ops/db"])
        .env("PASSAGE_DIR", env.home.join("stores/personal"))
        .env("PASSAGE_IDENTITIES_FILE", &env.identities_file)
        .output()
        .unwrap();
    assert!(
        show.status.success(),
        "expected -s team to decrypt with team identities_file despite ambient PASSAGE_IDENTITIES_FILE; stderr: {}",
        String::from_utf8_lossy(&show.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&show.stdout).trim(), "team-only");
}
