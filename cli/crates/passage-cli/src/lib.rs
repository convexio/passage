pub mod audit;
pub mod cli;
pub mod clipboard;
pub mod commands;
pub mod completions;
pub mod config;
pub mod crypto;
pub mod git;
pub mod otp;
pub mod qr_render;
pub mod tree;
pub mod wordlist;

use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use clap::{CommandFactory, Parser};

use crate::cli::{Cli, Commands, extract_leading_store_flag, is_known_subcommand, preprocess_args};
use crate::clipboard::run_clear_clip;
use crate::commands::{remote, store, stores};
use crate::config::{CliError, Config, Result, check_sneaky_path};

/// Main CLI entry point. Returns an exit code (0 on success, 2 on device cancel, 1 on error).
pub fn run() -> i32 {
    let raw_args: Vec<String> = std::env::args().collect();
    match run_with_args(raw_args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            e.exit_code()
        }
    }
}

pub fn run_with_args(raw_args: Vec<String>) -> Result<()> {
    let (leading_store, leading_consumed) = extract_leading_store_flag(&raw_args);
    let cmd_idx = 1 + leading_consumed;

    // Check for password-store extensions when enabled and first non-store arg is not a known subcommand or flag.
    if std::env::var("PASSWORD_STORE_ENABLE_EXTENSIONS").as_deref() == Ok("true")
        && raw_args.len() > cmd_idx
        && !is_known_subcommand(&raw_args[cmd_idx])
        && !raw_args[cmd_idx].starts_with('-')
    {
        let ext_config = Config::resolve(leading_store.as_deref())?;
        if let Some(status) = try_run_extension(&ext_config, &raw_args[cmd_idx], &raw_args[(cmd_idx + 1)..])? {
            if status == 0 {
                return Ok(());
            }
            return Err(CliError::msg(format!("Extension '{}' exited with status {status}.", raw_args[cmd_idx])));
        }
    }

    let normalized = preprocess_args(raw_args);
    let cli = Cli::parse_from(normalized);

    match cli.command {
        Commands::Stores { action } => return stores::cmd_stores(action),
        Commands::Completions { shell } => {
            let mut stdout = io::stdout().lock();
            completions::generate_completions(shell, &mut stdout)?;
            return Ok(());
        }
        Commands::Complete { kind, describe } => return completions::cmd_complete(cli.store.as_deref(), kind, describe),
        Commands::Version => {
            println!("passage {} (age 1.3 + PQ-E2EE)", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Commands::Mangen { dir } => return generate_manpages(&dir),
        Commands::ClearClip { seconds, hash, selection } => return run_clear_clip(seconds, &hash, &selection),
        _ => {}
    }

    let config = Config::resolve(cli.store.as_deref())?;

    match cli.command {
        Commands::Show(args) => store::cmd_show(&config, args),
        Commands::Find { terms } => store::cmd_find(&config, &terms),
        Commands::Grep { args } => store::cmd_grep(&config, &args),
        Commands::Insert(args) => store::cmd_insert(&config, args),
        Commands::Edit { pass_name } => store::cmd_edit(&config, &pass_name),
        Commands::Generate(args) => store::cmd_generate(&config, args),
        Commands::Reencrypt { path } => {
            store::cmd_reencrypt(&config, path.as_deref())?;
            Ok(())
        }
        Commands::Rm { recursive, force, pass_name } => store::cmd_rm(&config, recursive, force, &pass_name),
        Commands::Mv { force, old_path, new_path } => store::cmd_mv_cp(&config, true, force, &old_path, &new_path),
        Commands::Cp { force, old_path, new_path } => store::cmd_mv_cp(&config, false, force, &old_path, &new_path),
        Commands::Git { args } => git::cmd_git(&config, &args),
        Commands::Otp { clip, qrcode, pass_name } => store::cmd_otp(&config, clip, qrcode, &pass_name),
        Commands::Recipients { action } => store::cmd_recipients(&config, action),
        Commands::Audit(args) => commands::audit::cmd_audit(&config, args),
        Commands::Init { classic, no_git, recovery } => store::cmd_init(&config, classic, no_git, recovery),
        Commands::Ask(args) => remote::cmd_ask(&config, args),
        Commands::Pair(args) => remote::cmd_pair(&config, args),
        Commands::Passkey { action } => commands::fido::cmd_passkey(&config, action),
        Commands::Fido { action } => commands::fido::cmd_fido(&config, action),
        Commands::Agent(args) => commands::fido::cmd_agent(&config, args),
        Commands::Browser { action } => commands::fido::cmd_browser(action),
        Commands::Stores { .. }
        | Commands::Completions { .. }
        | Commands::Complete { .. }
        | Commands::Version
        | Commands::Mangen { .. }
        | Commands::ClearClip { .. } => unreachable!(),
    }
}

fn generate_manpages(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let cmd = Cli::command();
    let man = clap_mangen::Man::new(cmd.clone());
    let mut buf = Vec::new();
    man.render(&mut buf)?;
    fs::write(dir.join("passage.1"), buf)?;

    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let name = sub.get_name();
        let sub_man = clap_mangen::Man::new(sub.clone());
        let mut sub_buf = Vec::new();
        sub_man.render(&mut sub_buf)?;
        fs::write(dir.join(format!("passage-{name}.1")), sub_buf)?;
    }
    Ok(())
}

fn try_run_extension(config: &Config, name: &str, args: &[String]) -> Result<Option<i32>> {
    if !config.enable_extensions {
        return Ok(None);
    }
    check_sneaky_path(name)?;
    let ext_path = config.extensions_dir.join(format!("{name}.bash"));
    if !ext_path.is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ext_path)?.permissions().mode();
        if mode & 0o111 == 0 {
            return Ok(None);
        }
    }
    let status = Command::new("bash")
        .arg(&ext_path)
        .args(args)
        .env("PASSAGE_DIR", &config.store_dir)
        .env("PASSAGE_IDENTITIES_FILE", &config.identities_file)
        .env("PASSAGE_EXTENSIONS_DIR", &config.extensions_dir)
        .status()?;
    Ok(Some(status.code().unwrap_or(1)))
}
