use std::fs;
use std::path::PathBuf;
use std::process::Command;

use clap::CommandFactory;
use passage_cli::cli::Cli;
use tempfile::TempDir;

fn passage_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_passage"))
}

struct CompTestEnv {
    _tmp: TempDir,
    home: PathBuf,
    default_store: PathBuf,
    work_store: PathBuf,
    cwd_decoy: PathBuf,
    config_file: PathBuf,
}

impl CompTestEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let default_store = home.join(".passage/store");
        let work_store = home.join("work-store");
        let cwd_decoy = tmp.path().join("cwd");
        let config_file = home.join(".config/passage/stores.toml");

        fs::create_dir_all(default_store.join("email")).unwrap();
        fs::create_dir_all(default_store.join("dev/prod")).unwrap();
        fs::create_dir_all(default_store.join(".git/refs")).unwrap();
        fs::write(default_store.join(".age-recipients"), "age1dummy\n").unwrap();
        fs::write(default_store.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(default_store.join("email/personal.age"), b"dummy").unwrap();
        fs::write(default_store.join("dev/github.age"), b"dummy").unwrap();
        fs::write(default_store.join("dev/prod/db.age"), b"dummy").unwrap();
        fs::write(default_store.join("root-secret.age"), b"dummy").unwrap();
        fs::write(default_store.join("notes.txt"), b"not-age").unwrap();

        fs::create_dir_all(work_store.join("infra")).unwrap();
        fs::write(work_store.join("infra/k8s.age"), b"dummy").unwrap();
        fs::write(work_store.join("vpn.age"), b"dummy").unwrap();

        fs::create_dir_all(&cwd_decoy).unwrap();
        fs::write(cwd_decoy.join("LOCAL_DECOY_FILE.txt"), b"decoy").unwrap();

        fs::create_dir_all(config_file.parent().unwrap()).unwrap();
        fs::write(
            &config_file,
            format!(
                "default = \"personal\"\n\n[stores.personal]\npath = \"{}\"\n\n[stores.work]\npath = \"{}\"\n",
                default_store.display(),
                work_store.display()
            ),
        )
        .unwrap();

        Self { _tmp: tmp, home, default_store, work_store, cwd_decoy, config_file }
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = Command::new(passage_bin())
            .args(args)
            .current_dir(&self.cwd_decoy)
            .env("HOME", &self.home)
            .env("PASSAGE_CONFIG_FILE", &self.config_file)
            .env_remove("PASSAGE_DIR")
            .env_remove("PASSAGE_STORE")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "passage {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

#[test]
fn complete_helper_lists_entries_dirs_paths_and_stores() {
    let env = CompTestEnv::new();

    let entries = env.run_ok(&["__complete", "entries"]);
    let entry_lines: Vec<&str> = entries.lines().collect();
    assert_eq!(entry_lines, vec!["dev/github", "dev/prod/db", "email/personal", "root-secret"]);

    let dirs = env.run_ok(&["__complete", "dirs"]);
    let dir_lines: Vec<&str> = dirs.lines().collect();
    assert_eq!(dir_lines, vec!["dev/", "dev/prod/", "email/"]);

    let paths = env.run_ok(&["__complete", "paths", "--describe"]);
    assert!(paths.contains("dev/\tfolder\n"));
    assert!(paths.contains("dev/github\n"));
    assert!(paths.contains("email/personal\n"));
    assert!(!paths.contains(".git"));
    assert!(!paths.contains(".age-recipients"));
    assert!(!paths.contains("notes.txt"));

    // Respects explicit `-s <store>` override.
    let work_entries = env.run_ok(&["-s", "work", "__complete", "entries"]);
    let work_lines: Vec<&str> = work_entries.lines().collect();
    assert_eq!(work_lines, vec!["infra/k8s", "vpn"]);

    // Lists configured stores with default marker when `--describe` is set.
    let stores = env.run_ok(&["__complete", "stores", "--describe"]);
    assert!(stores.contains(&format!("personal\t{} (default)", env.default_store.display())));
    assert!(stores.contains(&format!("work\t{}", env.work_store.display())));
}

#[test]
fn complete_helper_degrades_silently_when_store_or_config_missing() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("empty-home");
    fs::create_dir_all(&home).unwrap();

    for args in [
        &["__complete", "entries"][..],
        &["__complete", "dirs"][..],
        &["__complete", "paths"][..],
        &["__complete", "stores"][..],
        &["-s", "nonexistent", "__complete", "entries"][..],
    ] {
        let out = Command::new(passage_bin())
            .args(args)
            .env("HOME", &home)
            .env_remove("PASSAGE_DIR")
            .env_remove("PASSAGE_STORE")
            .env_remove("PASSAGE_CONFIG_FILE")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert!(out.status.success(), "expected exit 0 for {:?}, stderr: {}", args, String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty(), "expected empty stdout for {:?}", args);
        assert!(out.stderr.is_empty(), "expected empty stderr for {:?}", args);
    }
}

#[test]
fn fish_completion_covers_all_visible_commands_and_excludes_hidden_ones() {
    let env = CompTestEnv::new();
    let script = env.run_ok(&["completions", "fish"]);

    // Hidden internal subcommands must never appear as completion candidates.
    for hidden in ["mangen", "__clear-clip"] {
        assert!(!script.contains(&format!("-a '{hidden}'")), "hidden subcommand {hidden} leaked into fish completions");
    }
    assert!(!script.contains("-a '__complete'"), "hidden subcommand __complete leaked into fish completions");

    // Every visible subcommand, alias, and long flag from Cli::command() must be emitted.
    let mut cmd = Cli::command();
    cmd.build();
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        assert!(script.contains(&format!("-a '{}'", sub.get_name())), "missing subcommand '{}' in fish completions", sub.get_name());
        for alias in sub.get_visible_aliases() {
            assert!(script.contains(&format!("-a '{alias}'")), "missing alias '{alias}' in fish completions");
        }
        for arg in sub.get_arguments() {
            if arg.is_hide_set() || arg.is_positional() || arg.get_id() == "store" {
                continue;
            }
            if let Some(long) = arg.get_long() {
                assert!(script.contains(&format!("-l {long}")), "missing flag '--{long}' for '{}' in fish completions", sub.get_name());
            }
        }
    }

    // `show -c/--clip` and `-q/--qrcode` must NOT force `-r` (they use require_equals).
    assert!(!script.contains("-l clip -r"), "show --clip should not set Fish -r");
    assert!(!script.contains("-l qrcode -r"), "show --qrcode should not set Fish -r");
}

#[test]
fn bash_and_zsh_completions_exclude_hidden_and_call_dynamic_helper() {
    let env = CompTestEnv::new();
    for shell in ["bash", "zsh"] {
        let script = env.run_ok(&["completions", shell]);
        assert!(script.contains("__complete paths"), "{shell} script missing dynamic paths helper");
        assert!(script.contains("__complete entries"), "{shell} script missing dynamic entries helper");
        assert!(script.contains("__complete dirs"), "{shell} script missing dynamic dirs helper");
        assert!(script.contains("__complete stores"), "{shell} script missing dynamic stores helper");
        assert!(!script.contains("mangen"), "{shell} script leaked hidden mangen subcommand");
        assert!(!script.contains("__clear-clip"), "{shell} script leaked hidden __clear-clip subcommand");
    }
}

#[test]
fn fish_live_completion_end_to_end() {
    if Command::new("fish").arg("--version").output().map(|o| !o.status.success()).unwrap_or(true) {
        return;
    }

    let env = CompTestEnv::new();
    let bin_dir = passage_bin().parent().unwrap().to_path_buf();
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", bin_dir.display());

    let run_fish_complete = |line: &str| -> String {
        let script = format!("passage completions fish | source; complete -C '{}'", line.replace('\'', "\\'"));
        let out = Command::new("fish")
            .args(["--no-config", "-c", &script])
            .current_dir(&env.cwd_decoy)
            .env("PATH", &test_path)
            .env("HOME", &env.home)
            .env("PASSAGE_CONFIG_FILE", &env.config_file)
            .env_remove("PASSAGE_DIR")
            .env_remove("PASSAGE_STORE")
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "fish complete -C {line:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // 1. Top-level `passage <TAB>`: offers both subcommands AND store entries/dirs, never CWD decoy or hidden cmds.
    let top = run_fish_complete("passage ");
    assert!(top.contains("show\t"), "top-level missing show: {top}");
    assert!(top.contains("dev/github"), "top-level missing implicit entry dev/github: {top}");
    assert!(top.contains("dev/\tfolder"), "top-level missing folder dev/: {top}");
    assert!(!top.contains("LOCAL_DECOY_FILE"), "top-level leaked CWD file: {top}");
    assert!(!top.contains("mangen"), "top-level leaked hidden mangen: {top}");
    assert!(!top.contains("__clear-clip"), "top-level leaked hidden __clear-clip: {top}");
    assert!(!top.contains("__complete"), "top-level leaked hidden __complete: {top}");

    // 2. `passage show <TAB>` and `passage show -c <TAB>` and implicit `passage -c <TAB>`: complete store entries/dirs, no CWD files.
    for cmdline in ["passage show ", "passage show -c ", "passage -c ", "passage edit "] {
        let out = run_fish_complete(cmdline);
        assert!(out.contains("dev/github"), "{cmdline} missing dev/github: {out}");
        assert!(out.contains("email/personal"), "{cmdline} missing email/personal: {out}");
        assert!(!out.contains("LOCAL_DECOY_FILE"), "{cmdline} leaked CWD file: {out}");
    }

    // 3. `passage otp <TAB>`: entries only (no folders).
    let otp = run_fish_complete("passage otp ");
    assert!(otp.contains("dev/github"), "otp missing entry: {otp}");
    assert!(!otp.contains("dev/\t"), "otp should not suggest folders: {otp}");
    assert!(!otp.contains("LOCAL_DECOY_FILE"), "otp leaked CWD file: {otp}");

    // 4. `passage -s <TAB>` and `passage stores rm <TAB>`: complete configured stores.
    for cmdline in ["passage -s ", "passage --store ", "passage stores rm ", "passage stores default "] {
        let out = run_fish_complete(cmdline);
        assert!(out.contains("personal\t"), "{cmdline} missing personal store: {out}");
        assert!(out.contains("work\t"), "{cmdline} missing work store: {out}");
        assert!(!out.contains("LOCAL_DECOY_FILE"), "{cmdline} leaked CWD file: {out}");
    }

    // 5. `passage -s work <TAB>` and `passage -s work show <TAB>`: switch dynamically to work store!
    for cmdline in ["passage -s work ", "passage -s work show ", "passage --store=work otp ", "passage -swork show "] {
        let out = run_fish_complete(cmdline);
        assert!(out.contains("infra/k8s"), "{cmdline} missing work entry infra/k8s: {out}");
        assert!(out.contains("vpn"), "{cmdline} missing work entry vpn: {out}");
        assert!(!out.contains("dev/github"), "{cmdline} leaked default store entry: {out}");
    }

    // 6. `passage reencrypt -p <TAB>` and `passage recipients ls -p <TAB>`: dirs only.
    for cmdline in ["passage reencrypt -p ", "passage recipients ls -p "] {
        let out = run_fish_complete(cmdline);
        assert!(out.contains("dev/\tfolder"), "{cmdline} missing dev/ folder: {out}");
        assert!(out.contains("email/\tfolder"), "{cmdline} missing email/ folder: {out}");
        assert!(!out.contains("dev/github"), "{cmdline} should only suggest folders: {out}");
    }

    // 7. `passage completions <TAB>` completes shells; `passage audit --fail-on <TAB>` completes severities.
    let shells = run_fish_complete("passage completions ");
    assert!(shells.contains("fish"), "completions missing fish: {shells}");
    assert!(shells.contains("zsh"), "completions missing zsh: {shells}");
    assert!(shells.contains("bash"), "completions missing bash: {shells}");
    assert!(!shells.contains("LOCAL_DECOY_FILE"), "completions leaked CWD file: {shells}");

    let fail_on = run_fish_complete("passage audit --fail-on ");
    assert!(fail_on.contains("critical"), "audit --fail-on missing critical: {fail_on}");
    assert!(fail_on.contains("high"), "audit --fail-on missing high: {fail_on}");
    assert!(!fail_on.contains("LOCAL_DECOY_FILE"), "audit --fail-on leaked CWD file: {fail_on}");

    // 8. `passage audit --offline <TAB>` DOES allow local filesystem completion!
    let offline = run_fish_complete("passage audit --offline ");
    assert!(offline.contains("LOCAL_DECOY_FILE.txt"), "audit --offline should complete local files: {offline}");
}
