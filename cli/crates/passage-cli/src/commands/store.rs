use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use passage_age::{
    check_recipients_compatibility, parse_recipient, parse_recipients_file, AgeIdentity,
    AgeRecipient, HybridIdentity, X25519Identity,
};
use rand::rngs::OsRng;
use rand::RngCore;
use rayon::prelude::*;
use regex::RegexBuilder;
use walkdir::WalkDir;
use zeroize::Zeroize;

use crate::cli::{GenerateArgs, InsertArgs, RecipientsCommand, ShowArgs};
use crate::clipboard::copy_to_clipboard;
use crate::config::{
    check_sneaky_path, local_hostname, set_mode_600, today_iso, use_color, yesno, CliError, Config,
    Result,
};
use crate::crypto::{
    atomic_write, decrypt_file_with, encrypt_to_file, find_recipients_file, has_plugin_identity,
    load_identities, resolve_recipient_source, SecureTempDir,
};
use crate::git::{
    find_git_dir, git_add_all_and_commit, git_add_and_commit, git_init_store, git_rm_and_commit,
};
use crate::otp::Otp;
use crate::qr_render::render_qr;
use crate::tree::print_tree;
use crate::wordlist::WORDS;

pub fn cmd_show(config: &Config, args: ShowArgs) -> Result<()> {
    let raw_path = args.pass_name.as_deref().unwrap_or("");
    check_sneaky_path(raw_path)?;

    let trimmed = raw_path.trim_matches('/');
    let passfile = if trimmed.is_empty() {
        None
    } else {
        let p = config.entry_file(trimmed);
        if p.is_file() {
            Some(p)
        } else {
            None
        }
    };

    if let Some(passfile) = passfile {
        let mut plaintext = decrypt_file_with(config, &passfile, None)?;
        if args.clip.is_none() && args.qrcode.is_none() {
            let mut stdout = io::stdout().lock();
            stdout.write_all(&plaintext)?;
            stdout.flush()?;
            plaintext.zeroize();
            return Ok(());
        }

        let line_num = args.clip.or(args.qrcode).unwrap_or(1);
        if line_num == 0 {
            plaintext.zeroize();
            return Err(CliError::msg(
                "Clip location '0' must be a positive line number.",
            ));
        }
        let text = String::from_utf8_lossy(&plaintext);
        let selected = text
            .lines()
            .nth(line_num - 1)
            .map(|s| s.trim_end_matches('\r').to_string())
            .filter(|s| !s.is_empty());
        plaintext.zeroize();

        let mut secret = selected.ok_or_else(|| {
            CliError::msg(format!(
                "There is no password to put on the clipboard at line {line_num}."
            ))
        })?;

        let res = if args.clip.is_some() {
            copy_to_clipboard(config, &secret, trimmed)
        } else {
            let ascii = !use_color(io::stdout().is_terminal());
            let qr = render_qr(&secret, ascii)?;
            print!("{qr}");
            Ok(())
        };
        secret.zeroize();
        return res;
    }

    let dir = config.entry_path(trimmed);
    if dir.is_dir() {
        let header = if trimmed.is_empty() {
            "Passage".to_string()
        } else {
            trimmed.to_string()
        };
        let mut stdout = io::stdout().lock();
        let color = use_color(io::stdout().is_terminal());
        print_tree(&mut stdout, &dir, &header, None, color)?;
        return Ok(());
    }

    if trimmed.is_empty() {
        Err(CliError::msg("Error: password store is empty."))
    } else {
        Err(CliError::msg(format!(
            "Error: {raw_path} is not in the password store."
        )))
    }
}

pub fn cmd_find(config: &Config, terms: &[String]) -> Result<()> {
    if terms.is_empty() {
        return Err(CliError::msg("Usage: passage find pass-names..."));
    }
    if !config.store_dir.is_dir() {
        return Err(CliError::msg("Error: password store is empty."));
    }
    let header = format!("Search Terms: {}", terms.join(","));
    let mut stdout = io::stdout().lock();
    let color = use_color(io::stdout().is_terminal());
    print_tree(&mut stdout, &config.store_dir, &header, Some(terms), color)
}

#[derive(Default)]
struct GrepOpts {
    ignore_case: bool,
    fixed_strings: bool,
    invert_match: bool,
    line_number: bool,
    word_regexp: bool,
    count_only: bool,
    files_with_matches: bool,
    color_mode: Option<String>,
    patterns: Vec<String>,
}

fn parse_grep_args(args: &[String]) -> Result<GrepOpts> {
    let mut opts = GrepOpts::default();
    let mut iter = args.iter().peekable();
    let mut after_ddash = false;

    while let Some(arg) = iter.next() {
        if !after_ddash && arg == "--" {
            after_ddash = true;
            continue;
        }
        if !after_ddash && arg.starts_with("--") {
            match arg.as_str() {
                "--ignore-case" => opts.ignore_case = true,
                "--extended-regexp" => {}
                "--fixed-strings" => opts.fixed_strings = true,
                "--invert-match" => opts.invert_match = true,
                "--line-number" => opts.line_number = true,
                "--word-regexp" => opts.word_regexp = true,
                "--count" => opts.count_only = true,
                "--files-with-matches" => opts.files_with_matches = true,
                "--color" | "--colour" => opts.color_mode = Some("always".into()),
                s if s.starts_with("--color=") => {
                    opts.color_mode = Some(s.trim_start_matches("--color=").to_string());
                }
                s if s.starts_with("--colour=") => {
                    opts.color_mode = Some(s.trim_start_matches("--colour=").to_string());
                }
                "--regexp" => {
                    let pat = iter
                        .next()
                        .ok_or_else(|| CliError::msg("Error: --regexp requires a pattern"))?;
                    opts.patterns.push(pat.clone());
                }
                other => {
                    return Err(CliError::msg(format!(
                        "Error: unsupported grep option '{other}'"
                    )));
                }
            }
            continue;
        }
        if !after_ddash && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut i = 0;
            while i < chars.len() {
                match chars[i] {
                    'i' => opts.ignore_case = true,
                    'E' | 'P' => {}
                    'F' => opts.fixed_strings = true,
                    'v' => opts.invert_match = true,
                    'n' => opts.line_number = true,
                    'w' => opts.word_regexp = true,
                    'c' => opts.count_only = true,
                    'l' => opts.files_with_matches = true,
                    'e' => {
                        let rest: String = chars[i + 1..].iter().collect();
                        if !rest.is_empty() {
                            opts.patterns.push(rest);
                        } else {
                            let pat = iter
                                .next()
                                .ok_or_else(|| CliError::msg("Error: -e requires a pattern"))?;
                            opts.patterns.push(pat.clone());
                        }
                        break;
                    }
                    other => {
                        return Err(CliError::msg(format!(
                            "Error: unsupported grep flag '-{other}'"
                        )));
                    }
                }
                i += 1;
            }
            continue;
        }
        opts.patterns.push(arg.clone());
    }

    if opts.patterns.is_empty() {
        return Err(CliError::msg(
            "Usage: passage grep [GREPOPTIONS] search-string",
        ));
    }
    Ok(opts)
}

pub fn cmd_grep(config: &Config, args: &[String]) -> Result<()> {
    let opts = parse_grep_args(args)?;
    let combined = opts
        .patterns
        .iter()
        .map(|p| {
            let body = if opts.fixed_strings {
                regex::escape(p)
            } else {
                p.clone()
            };
            if opts.word_regexp {
                format!(r"\b(?:{body})\b")
            } else {
                body
            }
        })
        .collect::<Vec<_>>()
        .join("|");

    let re = RegexBuilder::new(&combined)
        .case_insensitive(opts.ignore_case)
        .build()
        .map_err(|e| CliError::msg(format!("Error: invalid grep pattern: {e}")))?;

    if !config.store_dir.is_dir() {
        return Err(CliError::msg("Error: password store is empty."));
    }

    let identities = if config.age_bin.is_none() {
        Some(load_identities(config)?)
    } else {
        None
    };

    let files = collect_age_files(&config.store_dir, true);
    let color = match opts.color_mode.as_deref() {
        Some("always") => true,
        Some("never") => false,
        _ => use_color(io::stdout().is_terminal()),
    };

    let process_one = |path: &PathBuf| -> Option<(String, Vec<String>)> {
        let mut plain = decrypt_file_with(config, path, identities.as_deref()).ok()?;
        let text = String::from_utf8_lossy(&plain);
        let mut matched_lines = Vec::new();
        let mut match_count = 0usize;

        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim_end_matches('\r');
            let is_match = re.is_match(line);
            let keep = if opts.invert_match {
                !is_match
            } else {
                is_match
            };
            if keep {
                match_count += 1;
                if opts.files_with_matches || opts.count_only {
                    continue;
                }
                let formatted = if color && !opts.invert_match {
                    re.replace_all(line, "\x1b[1;31m$0\x1b[0m").into_owned()
                } else {
                    line.to_string()
                };
                if opts.line_number {
                    matched_lines.push(format!("{}:{formatted}", idx + 1));
                } else {
                    matched_lines.push(formatted);
                }
            }
        }
        plain.zeroize();

        if match_count == 0 {
            return None;
        }
        let rel = path
            .strip_prefix(&config.store_dir)
            .ok()?
            .to_string_lossy()
            .replace('\\', "/");
        let display = rel.strip_suffix(".age").unwrap_or(&rel).to_string();
        if opts.count_only {
            matched_lines.push(match_count.to_string());
        }
        Some((display, matched_lines))
    };

    let sequential = identities
        .as_deref()
        .map(has_plugin_identity)
        .unwrap_or(false);

    let mut results: Vec<(String, Vec<String>)> = if sequential {
        files.iter().filter_map(process_one).collect()
    } else {
        files.par_iter().filter_map(process_one).collect()
    };
    results.sort_by(|a, b| a.0.cmp(&b.0));

    let mut stdout = io::stdout().lock();
    for (display, lines) in results {
        if opts.files_with_matches {
            writeln!(stdout, "{display}")?;
            continue;
        }
        if color {
            if let Some((dir, name)) = display.rsplit_once('/') {
                writeln!(stdout, "\x1b[94m{dir}/\x1b[1m{name}\x1b[0m:")?;
            } else {
                writeln!(stdout, "\x1b[94m\x1b[1m{display}\x1b[0m:")?;
            }
        } else {
            writeln!(stdout, "{display}:")?;
        }
        for line in lines {
            writeln!(stdout, "{line}")?;
        }
    }
    Ok(())
}

pub fn cmd_insert(config: &Config, args: InsertArgs) -> Result<()> {
    let path = args.pass_name.trim_matches('/');
    check_sneaky_path(path)?;
    if path.is_empty() {
        return Err(CliError::msg("Error: pass-name must not be empty."));
    }

    let passfile = config.entry_file(path);
    if !args.force
        && passfile.exists()
        && !yesno(&format!(
            "An entry already exists for {path}. Overwrite it?"
        ))?
    {
        return Err(CliError::msg("Aborted."));
    }

    let rel_dir = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
    let mut plaintext: Vec<u8>;

    if args.multiline {
        if io::stdin().is_terminal() {
            eprintln!("Enter contents of {path} and press Ctrl+D when finished:\n");
        }
        plaintext = Vec::new();
        io::stdin().read_to_end(&mut plaintext)?;
    } else if args.echo || !io::stdin().is_terminal() {
        if io::stdin().is_terminal() {
            let mut stderr = io::stderr();
            write!(stderr, "Enter password for {path}: ")?;
            stderr.flush()?;
        }
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        let stripped = line.trim_end_matches(['\r', '\n']);
        plaintext = format!("{stripped}\n").into_bytes();
        line.zeroize();
    } else {
        let mut pw1 = rpassword::prompt_password(format!("Enter password for {path}: "))?;
        let mut pw2 = rpassword::prompt_password(format!("Retype password for {path}: "))?;
        if pw1 != pw2 {
            pw1.zeroize();
            pw2.zeroize();
            return Err(CliError::msg("Error: the entered passwords do not match."));
        }
        pw2.zeroize();
        plaintext = format!("{pw1}\n").into_bytes();
        pw1.zeroize();
    }

    if let Some(parent) = passfile.parent() {
        fs::create_dir_all(parent)?;
    }
    let res = encrypt_to_file(config, rel_dir, &passfile, &plaintext);
    plaintext.zeroize();
    res?;

    git_add_and_commit(
        config,
        &passfile,
        &format!("Add given password for {path} to store."),
    )?;
    Ok(())
}

pub fn cmd_edit(config: &Config, pass_name: &str) -> Result<()> {
    let path = pass_name.trim_matches('/');
    check_sneaky_path(path)?;
    if path.is_empty() {
        return Err(CliError::msg("Error: pass-name must not be empty."));
    }

    let passfile = config.entry_file(path);
    let rel_dir = Path::new(path).parent().unwrap_or_else(|| Path::new(""));
    let tmp_dir = SecureTempDir::new()?;

    let safe_name = path.replace(['/', '\\'], "-");
    let tmp_file = tmp_dir.path().join(format!("{safe_name}.txt"));

    let mut original: Option<Vec<u8>> = None;
    let action = if passfile.is_file() {
        let plain = decrypt_file_with(config, &passfile, None)?;
        fs::write(&tmp_file, &plain)?;
        set_mode_600(&tmp_file)?;
        original = Some(plain);
        "Edit"
    } else {
        fs::write(&tmp_file, b"")?;
        set_mode_600(&tmp_file)?;
        "Add"
    };

    let editor = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("EDITOR")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "vi".to_string());

    run_editor(&editor, &tmp_file)?;

    if !tmp_file.is_file() {
        if let Some(ref mut orig) = original {
            orig.zeroize();
        }
        return Err(CliError::msg("New password not saved."));
    }

    let mut edited = fs::read(&tmp_file)?;
    #[cfg(windows)]
    {
        if edited.windows(2).any(|w| w == b"\r\n") {
            let normalized = String::from_utf8_lossy(&edited).replace("\r\n", "\n");
            edited.zeroize();
            edited = normalized.into_bytes();
        }
    }

    let unchanged = match original {
        Some(mut orig) => {
            let same = orig == edited;
            orig.zeroize();
            same
        }
        None => edited.is_empty(),
    };

    if unchanged {
        edited.zeroize();
        eprintln!("Password unchanged.");
        return Ok(());
    }

    if let Some(parent) = passfile.parent() {
        fs::create_dir_all(parent)?;
    }
    let res = encrypt_to_file(config, rel_dir, &passfile, &edited);
    edited.zeroize();
    res?;

    git_add_and_commit(
        config,
        &passfile,
        &format!("{action} password for {path} using {editor}."),
    )?;
    Ok(())
}

fn run_editor(editor: &str, file: &Path) -> Result<()> {
    let parts: Vec<&str> = editor.split_whitespace().collect();
    if parts.is_empty() {
        return Err(CliError::msg("Error: editor command is empty."));
    }
    let status = Command::new(parts[0])
        .args(&parts[1..])
        .arg(file)
        .status()
        .map_err(|e| CliError::msg(format!("Error: failed to run editor '{editor}': {e}")))?;
    if !status.success() {
        return Err(CliError::msg(format!(
            "Error: editor '{editor}' exited with status {}.",
            status.code().unwrap_or(1)
        )));
    }
    Ok(())
}

pub fn cmd_generate(config: &Config, args: GenerateArgs) -> Result<()> {
    let path = args.pass_name.trim_matches('/');
    check_sneaky_path(path)?;
    if path.is_empty() {
        return Err(CliError::msg("Error: pass-name must not be empty."));
    }

    let passfile = config.entry_file(path);
    let rel_dir = Path::new(path).parent().unwrap_or_else(|| Path::new(""));

    if !args.in_place
        && !args.force
        && passfile.exists()
        && !yesno(&format!(
            "An entry already exists for {path}. Overwrite it?"
        ))?
    {
        return Err(CliError::msg("Aborted."));
    }

    let mut password = if let Some(word_count) = args.words {
        if word_count == 0 {
            return Err(CliError::msg("Error: --words must be greater than zero."));
        }
        generate_passphrase(word_count)
    } else {
        let length = args.length.unwrap_or(config.generated_length);
        if length == 0 {
            return Err(CliError::msg(
                "Error: pass-length must be greater than zero.",
            ));
        }
        let spec = if args.no_symbols {
            &config.character_set_no_symbols
        } else {
            &config.character_set
        };
        let alphabet = expand_charset(spec);
        if alphabet.is_empty() {
            return Err(CliError::msg(
                "Error: character set expanded to zero characters.",
            ));
        }
        generate_random_string(&alphabet, length)
    };

    let mut plaintext: Vec<u8> = if args.in_place && passfile.is_file() {
        let mut existing = decrypt_file_with(config, &passfile, None)?;
        let existing_str = String::from_utf8_lossy(&existing);
        let mut combined = String::with_capacity(password.len() + existing_str.len() + 2);
        combined.push_str(&password);
        combined.push('\n');
        let mut lines = existing_str.split_inclusive('\n');
        let _first = lines.next();
        for rest in lines {
            combined.push_str(rest);
        }
        existing.zeroize();
        combined.into_bytes()
    } else {
        format!("{password}\n").into_bytes()
    };

    if let Some(parent) = passfile.parent() {
        fs::create_dir_all(parent)?;
    }
    let enc_res = encrypt_to_file(config, rel_dir, &passfile, &plaintext);
    plaintext.zeroize();
    enc_res?;

    let verb = if args.in_place { "Replace" } else { "Add" };
    git_add_and_commit(
        config,
        &passfile,
        &format!("{verb} generated password for {path}."),
    )?;

    let out_res = if args.clip {
        copy_to_clipboard(config, &password, path)
    } else if args.qrcode {
        let ascii = !use_color(io::stdout().is_terminal());
        let qr = render_qr(&password, ascii)?;
        print!("{qr}");
        Ok(())
    } else {
        if use_color(io::stdout().is_terminal()) {
            println!(
                "\x1b[1mThe generated password for \x1b[4m{path}\x1b[24m is:\x1b[0m\n\x1b[1m\x1b[93m{password}\x1b[0m"
            );
        } else {
            println!("The generated password for {path} is:\n{password}");
        }
        Ok(())
    };
    password.zeroize();
    out_res
}

fn generate_passphrase(words: usize) -> String {
    let mut picked = Vec::with_capacity(words);
    for _ in 0..words {
        let idx = uniform_index(WORDS.len());
        picked.push(WORDS[idx]);
    }
    picked.join("-")
}

fn generate_random_string(alphabet: &[char], length: usize) -> String {
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        let idx = uniform_index(alphabet.len());
        out.push(alphabet[idx]);
    }
    out
}

fn uniform_index(bound: usize) -> usize {
    assert!(bound > 0);
    let bound_u64 = bound as u64;
    let zone = u64::MAX - (u64::MAX % bound_u64);
    loop {
        let v = OsRng.next_u64();
        if v < zone {
            return (v % bound_u64) as usize;
        }
    }
}

/// Expands POSIX character classes (`[:alnum:]`, `[:punct:]`, etc.) and literal characters.
fn expand_charset(spec: &str) -> Vec<char> {
    let mut chars: Vec<char> = Vec::new();
    let mut rest = spec;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("[:alnum:]") {
            chars.extend('0'..='9');
            chars.extend('A'..='Z');
            chars.extend('a'..='z');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:alpha:]") {
            chars.extend('A'..='Z');
            chars.extend('a'..='z');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:digit:]") {
            chars.extend('0'..='9');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:lower:]") {
            chars.extend('a'..='z');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:upper:]") {
            chars.extend('A'..='Z');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:xdigit:]") {
            chars.extend('0'..='9');
            chars.extend('A'..='F');
            chars.extend('a'..='f');
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:punct:]") {
            chars.extend("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~".chars());
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:graph:]") {
            for b in 0x21u8..=0x7eu8 {
                chars.push(b as char);
            }
            rest = after;
        } else if let Some(after) = rest.strip_prefix("[:print:]") {
            for b in 0x20u8..=0x7eu8 {
                chars.push(b as char);
            }
            rest = after;
        } else {
            let mut it = rest.chars();
            if let Some(c) = it.next() {
                chars.push(c);
                rest = it.as_str();
            }
        }
    }
    chars.sort_unstable();
    chars.dedup();
    chars
}

pub fn cmd_reencrypt(config: &Config, subpath: Option<&str>) -> Result<usize> {
    let sub = subpath.unwrap_or("").trim_matches('/');
    check_sneaky_path(sub)?;
    let target = config.entry_path(sub);
    if !sub.is_empty() && !target.is_dir() && target.exists() {
        return Err(CliError::msg(format!(
            "Error: {} exists but is not a directory.",
            target.display()
        )));
    }
    if !target.exists() {
        return Err(CliError::msg(format!(
            "Error: {} does not exist.",
            target.display()
        )));
    }

    let count = reencrypt_path(config, &target)?;
    let msg = if sub.is_empty() {
        "Reencrypted store.".to_string()
    } else {
        format!("Reencrypted {sub}.")
    };
    git_add_and_commit(config, &target, &msg)?;
    Ok(count)
}

/// Re-encrypts all non-symlink `.age` files under `target` (file or directory) respecting nearest `.age-recipients`.
pub fn reencrypt_path(config: &Config, target: &Path) -> Result<usize> {
    let files: Vec<PathBuf> = if target.is_file() {
        if target.extension().and_then(|e| e.to_str()) == Some("age") && !target.is_symlink() {
            vec![target.to_path_buf()]
        } else {
            Vec::new()
        }
    } else {
        collect_age_files(target, false)
    };

    if files.is_empty() {
        return Ok(0);
    }

    let identities: Option<Vec<Box<dyn AgeIdentity>>> = if config.age_bin.is_none() {
        Some(load_identities(config)?)
    } else {
        None
    };

    let reencrypt_one = |file: &PathBuf| -> Result<()> {
        let rel = file
            .strip_prefix(&config.store_dir)
            .unwrap_or(file.as_path());
        let rel_dir = rel.parent().unwrap_or_else(|| Path::new(""));
        let display = rel
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches(".age")
            .to_string();
        let mut plain = decrypt_file_with(config, file, identities.as_deref())?;
        let res = encrypt_to_file(config, rel_dir, file, &plain);
        plain.zeroize();
        res?;
        eprintln!("{display}: reencrypted");
        Ok(())
    };

    let sequential = identities
        .as_deref()
        .map(has_plugin_identity)
        .unwrap_or(false);

    if sequential {
        for f in &files {
            reencrypt_one(f)?;
        }
    } else {
        files.par_iter().try_for_each(reencrypt_one)?;
    }

    Ok(files.len())
}

pub fn cmd_rm(config: &Config, recursive: bool, force: bool, pass_name: &str) -> Result<()> {
    check_sneaky_path(pass_name)?;
    let trimmed = pass_name.trim_matches('/');
    if trimmed.is_empty() {
        return Err(CliError::msg("Error: pass-name must not be empty."));
    }

    let passdir = config.entry_path(trimmed);
    let passfile = config.entry_file(trimmed);
    let target = if passfile.is_file() && !(passdir.is_dir() && pass_name.ends_with('/')) {
        passfile
    } else if passdir.exists() {
        passdir
    } else {
        return Err(CliError::msg(format!(
            "Error: {pass_name} is not in the password store."
        )));
    };

    if target.is_dir() && !recursive {
        return Err(CliError::msg(format!(
            "Error: {pass_name} is a directory. Use -r/--recursive to delete it."
        )));
    }

    if !force
        && !yesno(&format!(
            "Are you sure you would like to delete {pass_name}?"
        ))?
    {
        return Err(CliError::msg("Aborted."));
    }

    if target.is_dir() {
        fs::remove_dir_all(&target)?;
    } else {
        fs::remove_file(&target)?;
    }
    eprintln!("removed '{}'", target.display());

    git_rm_and_commit(config, &target, &format!("Remove {pass_name} from store."))?;
    prune_empty_parents(target.parent(), &config.store_dir);
    Ok(())
}

pub fn cmd_mv_cp(
    config: &Config,
    is_move: bool,
    force: bool,
    old_name: &str,
    new_name: &str,
) -> Result<()> {
    check_sneaky_path(old_name)?;
    check_sneaky_path(new_name)?;

    let old_trimmed = old_name.trim_matches('/');
    let new_trimmed = new_name.trim_start_matches('/');
    if old_trimmed.is_empty() || new_trimmed.trim_matches('/').is_empty() {
        return Err(CliError::msg(
            "Error: source and destination paths must not be empty.",
        ));
    }

    let old_file = config.entry_file(old_trimmed);
    let old_dir_cand = config.entry_path(old_trimmed);
    let src = if old_file.is_file() && !(old_dir_cand.is_dir() && old_name.ends_with('/')) {
        old_file
    } else if old_dir_cand.exists() {
        old_dir_cand
    } else {
        return Err(CliError::msg(format!(
            "Error: {old_name} is not in the password store."
        )));
    };

    let dst_base = config.entry_path(new_trimmed.trim_end_matches('/'));
    let dst = if src.is_dir() {
        if dst_base.is_dir() {
            dst_base.join(src.file_name().unwrap_or_default())
        } else {
            dst_base
        }
    } else if dst_base.is_dir() || new_name.ends_with('/') {
        fs::create_dir_all(&dst_base)?;
        dst_base.join(src.file_name().unwrap_or_default())
    } else {
        config.entry_file(new_trimmed.trim_end_matches('/'))
    };

    if dst.exists() && !force && !yesno(&format!("Overwrite {}?", dst.display()))? {
        return Err(CliError::msg("Aborted."));
    }

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }

    let src_rel_dir = src
        .strip_prefix(&config.store_dir)
        .ok()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();

    if is_move {
        if fs::rename(&src, &dst).is_err() {
            copy_recursive(&src, &dst)?;
            if src.is_dir() {
                fs::remove_dir_all(&src)?;
            } else {
                fs::remove_file(&src)?;
            }
        }
    } else {
        copy_recursive(&src, &dst)?;
    }

    let dst_rel_dir = dst
        .strip_prefix(&config.store_dir)
        .ok()
        .and_then(|p| p.parent())
        .unwrap_or_else(|| Path::new(""))
        .to_path_buf();

    // Selectively re-encrypt when recipient resolution differs between source and destination.
    let src_recips = resolve_recipient_source(config, &src_rel_dir);
    let dst_recips = resolve_recipient_source(config, &dst_rel_dir);
    if src_recips != dst_recips {
        reencrypt_path(config, &dst)?;
    }

    if is_move {
        let _ = git_rm_and_commit(config, &src, &format!("Remove {old_name}."));
        git_add_and_commit(config, &dst, &format!("Rename {old_name} to {new_name}."))?;
        prune_empty_parents(src.parent(), &config.store_dir);
    } else {
        git_add_and_commit(config, &dst, &format!("Copy {old_name} to {new_name}."))?;
    }

    Ok(())
}

fn copy_recursive(src: &Path, dst: &Path) -> Result<()> {
    if src.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            copy_recursive(&child_src, &child_dst)?;
        }
    } else {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(src, dst)?;
        set_mode_600(dst)?;
    }
    Ok(())
}

pub fn cmd_otp(config: &Config, clip: bool, qrcode: bool, pass_name: &str) -> Result<()> {
    let trimmed = pass_name.trim_matches('/');
    check_sneaky_path(trimmed)?;
    let passfile = config.entry_file(trimmed);
    if !passfile.is_file() {
        return Err(CliError::msg(format!(
            "Error: {pass_name} is not in the password store."
        )));
    }
    let mut plaintext = decrypt_file_with(config, &passfile, None)?;
    let text = String::from_utf8_lossy(&plaintext);
    let otp = Otp::parse_entry(&text);
    plaintext.zeroize();

    let otp = otp.ok_or_else(|| {
        CliError::msg(format!(
            "Error: no otpauth:// URI or otp_secret field found in {pass_name}."
        ))
    })?;

    let code = otp.code_now();
    if clip {
        copy_to_clipboard(config, &code, &format!("{trimmed} (OTP)"))
    } else if qrcode {
        let ascii = !use_color(io::stdout().is_terminal());
        let qr = render_qr(&code, ascii)?;
        print!("{qr}");
        Ok(())
    } else {
        println!("{code}");
        Ok(())
    }
}

pub fn cmd_recipients(config: &Config, action: Option<RecipientsCommand>) -> Result<()> {
    let action = action.unwrap_or(RecipientsCommand::Ls { path: None });
    match action {
        RecipientsCommand::Ls { path } => {
            let sub = path.as_deref().unwrap_or("").trim_matches('/');
            check_sneaky_path(sub)?;
            let rf = find_recipients_file(&config.store_dir, Path::new(sub)).ok_or_else(|| {
                CliError::msg(format!(
                    "Error: no .age-recipients file found under {}.",
                    config.entry_path(sub).display()
                ))
            })?;
            let contents = fs::read_to_string(&rf)?;
            println!("Recipients file: {}", rf.display());
            let mut last_comment: Option<String> = None;
            let mut parsed_list: Vec<Box<dyn AgeRecipient>> = Vec::new();
            for line in contents.lines() {
                let l = line.trim();
                if l.is_empty() {
                    last_comment = None;
                    continue;
                }
                if let Some(c) = l.strip_prefix('#') {
                    last_comment = Some(c.trim().to_string());
                    continue;
                }
                let kind = classify_recipient(l);
                match parse_recipient(l) {
                    Ok(r) => parsed_list.push(r),
                    Err(e) => {
                        println!("  [INVALID] {l} ({e})");
                        last_comment = None;
                        continue;
                    }
                }
                if let Some(ref c) = last_comment {
                    println!("  [{kind}] {l}  # {c}");
                } else {
                    println!("  [{kind}] {l}");
                }
                last_comment = None;
            }
            let refs: Vec<&dyn AgeRecipient> = parsed_list.iter().map(|r| r.as_ref()).collect();
            if let Err(e) = check_recipients_compatibility(&refs) {
                eprintln!("Warning: {e}");
            }
            Ok(())
        }
        RecipientsCommand::Check { path } => {
            let sub = path.as_deref().unwrap_or("").trim_matches('/');
            check_sneaky_path(sub)?;
            let rf = find_recipients_file(&config.store_dir, Path::new(sub)).ok_or_else(|| {
                CliError::msg(format!(
                    "Error: no .age-recipients file found under {}.",
                    config.entry_path(sub).display()
                ))
            })?;
            let contents = fs::read_to_string(&rf)?;
            let recips = parse_recipients_file(&contents)?;
            let refs: Vec<&dyn AgeRecipient> = recips.iter().map(|r| r.as_ref()).collect();
            check_recipients_compatibility(&refs)?;
            let mode = if recips.iter().any(|r| r.labels().contains("postquantum")) {
                "post-quantum"
            } else {
                "classic"
            };
            println!(
                "OK: {} valid {mode} recipient(s) in {}",
                recips.len(),
                rf.display()
            );
            Ok(())
        }
        RecipientsCommand::Add {
            comment,
            reencrypt,
            path,
            recipient,
        } => {
            let sub = path.as_deref().unwrap_or("").trim_matches('/');
            check_sneaky_path(sub)?;
            let recipient = recipient.trim();
            let new_recip = parse_recipient(recipient)?;

            let target_dir = config.entry_path(sub);
            fs::create_dir_all(&target_dir)?;
            let rf = target_dir.join(".age-recipients");

            let existing_contents = if rf.is_file() {
                fs::read_to_string(&rf)?
            } else {
                String::new()
            };

            if existing_contents.lines().any(|l| l.trim() == recipient) {
                eprintln!("Recipient already present in {}", rf.display());
                return Ok(());
            }

            // Check compatibility with existing recipients
            if !existing_contents.trim().is_empty() {
                let mut all = parse_recipients_file(&existing_contents)?;
                all.push(new_recip);
                let refs: Vec<&dyn AgeRecipient> = all.iter().map(|r| r.as_ref()).collect();
                check_recipients_compatibility(&refs)?;
            }

            let mut updated = existing_contents;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            if let Some(c) = comment {
                updated.push_str(&format!("# {}\n", c.trim()));
            }
            updated.push_str(recipient);
            updated.push('\n');

            atomic_write(&rf, updated.as_bytes())?;
            git_add_and_commit(config, &rf, "Add recipient to .age-recipients.")?;

            if reencrypt {
                cmd_reencrypt(config, path.as_deref())?;
            }
            Ok(())
        }
        RecipientsCommand::Rm {
            reencrypt,
            path,
            recipient,
        } => {
            let sub = path.as_deref().unwrap_or("").trim_matches('/');
            check_sneaky_path(sub)?;
            let rf = find_recipients_file(&config.store_dir, Path::new(sub)).ok_or_else(|| {
                CliError::msg(format!(
                    "Error: no .age-recipients file found under {}.",
                    config.entry_path(sub).display()
                ))
            })?;
            let contents = fs::read_to_string(&rf)?;
            let lines: Vec<&str> = contents.lines().collect();
            let needle = recipient.trim();

            let mut match_indices = Vec::new();
            for (idx, line) in lines.iter().enumerate() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if l == needle || l.contains(needle) {
                    match_indices.push(idx);
                }
            }
            if match_indices.is_empty() {
                return Err(CliError::msg(format!(
                    "Error: no recipient matching '{needle}' found in {}.",
                    rf.display()
                )));
            }
            if match_indices.len() > 1 {
                return Err(CliError::msg(format!(
                    "Error: '{needle}' matches {} recipients; provide a more specific string.",
                    match_indices.len()
                )));
            }

            let rm_idx = match_indices[0];
            let mut drop_indices = vec![rm_idx];
            if rm_idx > 0 && lines[rm_idx - 1].trim().starts_with('#') {
                drop_indices.push(rm_idx - 1);
            }

            let mut out = String::new();
            for (idx, line) in lines.iter().enumerate() {
                if !drop_indices.contains(&idx) {
                    out.push_str(line);
                    out.push('\n');
                }
            }

            // Ensure at least one recipient remains
            if parse_recipients_file(&out).is_err() {
                return Err(CliError::msg(
                    "Error: refusing to remove the last remaining recipient.",
                ));
            }

            atomic_write(&rf, out.as_bytes())?;
            git_add_and_commit(config, &rf, "Remove recipient from .age-recipients.")?;

            if reencrypt {
                cmd_reencrypt(config, path.as_deref())?;
            }
            Ok(())
        }
        RecipientsCommand::Revoke {
            dry_run,
            no_reencrypt,
            json,
            recipient,
        } => cmd_recipients_revoke(config, &recipient, dry_run, no_reencrypt, json),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RevokeReport {
    pub dry_run: bool,
    pub revoked_recipient: String,
    pub revoked_kind: String,
    pub revoked_labels: Vec<String>,
    pub affected_folders: Vec<String>,
    pub reencrypted_count: usize,
    pub entries_to_rotate: Vec<String>,
    pub git_history_warning: bool,
}

fn collect_recipients_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let walker = WalkDir::new(root).follow_links(false).into_iter();
    for entry in walker.filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        name != ".git" && name != ".extensions"
    }) {
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_file() && entry.file_name() == ".age-recipients" {
            out.push(entry.path().to_path_buf());
        }
    }
    out.sort();
    out
}

fn cmd_recipients_revoke(
    config: &Config,
    needle: &str,
    dry_run: bool,
    no_reencrypt: bool,
    json: bool,
) -> Result<()> {
    if !config.store_dir.is_dir() {
        return Err(CliError::msg("Error: password store is empty."));
    }
    let needle = needle.trim();
    if needle.is_empty() {
        return Err(CliError::msg(
            "Error: recipient to revoke must not be empty.",
        ));
    }

    let all_rf = collect_recipients_files(&config.store_dir);
    if all_rf.is_empty() {
        return Err(CliError::msg(format!(
            "Error: no .age-recipients files found in {}.",
            config.store_dir.display()
        )));
    }

    // 1. Resolve an unambiguous canonical recipient across all `.age-recipients` files.
    let mut matched_recipients: BTreeSet<String> = BTreeSet::new();
    let mut file_contents: Vec<(PathBuf, String)> = Vec::with_capacity(all_rf.len());
    for rf in &all_rf {
        let contents = fs::read_to_string(rf)?;
        for line in contents.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if l == needle || l.contains(needle) {
                matched_recipients.insert(l.to_string());
            }
        }
        file_contents.push((rf.clone(), contents));
    }

    if matched_recipients.is_empty() {
        return Err(CliError::msg(format!(
            "Error: no recipient matching '{needle}' found in any .age-recipients file."
        )));
    }
    if matched_recipients.len() > 1 {
        let choices: Vec<String> = matched_recipients.into_iter().collect();
        return Err(CliError::msg(format!(
            "Error: '{needle}' matches {} distinct recipients ({}); provide a more specific string.",
            choices.len(),
            choices.join(", ")
        )));
    }
    let target_recipient = matched_recipients.into_iter().next().unwrap();

    // 2. Plan edits for every `.age-recipients` containing `target_recipient`, ensuring none become empty.
    let mut planned_writes: Vec<(PathBuf, String, String)> = Vec::new();
    let mut labels_set: BTreeSet<String> = BTreeSet::new();

    for (rf, contents) in &file_contents {
        let lines: Vec<&str> = contents.lines().collect();
        let mut drop_indices: HashSet<usize> = HashSet::new();
        let mut found = false;

        for (idx, line) in lines.iter().enumerate() {
            if line.trim() == target_recipient {
                found = true;
                drop_indices.insert(idx);
                if idx > 0 {
                    let prev = lines[idx - 1].trim();
                    if let Some(comment) = prev.strip_prefix('#') {
                        drop_indices.insert(idx - 1);
                        let trimmed_comment = comment.trim();
                        if !trimmed_comment.is_empty() {
                            labels_set.insert(trimmed_comment.to_string());
                        }
                    }
                }
            }
        }

        if !found {
            continue;
        }

        let mut updated = String::new();
        for (idx, line) in lines.iter().enumerate() {
            if !drop_indices.contains(&idx) {
                updated.push_str(line);
                updated.push('\n');
            }
        }

        let folder = rf
            .parent()
            .and_then(|p| p.strip_prefix(&config.store_dir).ok())
            .map(|p| {
                let s = p.to_string_lossy().replace('\\', "/");
                if s.is_empty() {
                    ".".to_string()
                } else {
                    s
                }
            })
            .unwrap_or_else(|| ".".to_string());

        if parse_recipients_file(&updated).is_err() {
            return Err(CliError::msg(format!(
                "Error: refusing to revoke the last remaining recipient in folder '{folder}' ({}).",
                rf.display()
            )));
        }

        planned_writes.push((rf.clone(), folder, updated));
    }

    let affected_rf_set: HashSet<PathBuf> =
        planned_writes.iter().map(|(rf, _, _)| rf.clone()).collect();
    let affected_folders: Vec<String> = planned_writes.iter().map(|(_, f, _)| f.clone()).collect();

    // 3. Identify every `.age` entry whose governing `.age-recipients` file is in `affected_rf_set`.
    let all_entries = collect_age_files(&config.store_dir, false);
    let mut affected_files: Vec<PathBuf> = Vec::new();
    let mut entries_to_rotate: Vec<String> = Vec::new();

    for file in all_entries {
        let rel = file
            .strip_prefix(&config.store_dir)
            .unwrap_or(file.as_path());
        let rel_dir = rel.parent().unwrap_or_else(|| Path::new(""));
        if let Some(governing_rf) = find_recipients_file(&config.store_dir, rel_dir) {
            if affected_rf_set.contains(&governing_rf) {
                let display = rel
                    .to_string_lossy()
                    .replace('\\', "/")
                    .trim_end_matches(".age")
                    .to_string();
                affected_files.push(file);
                entries_to_rotate.push(display);
            }
        }
    }
    entries_to_rotate.sort();

    // 4. Execute mutations unless `--dry-run`.
    let mut reencrypted_count = 0usize;
    if !dry_run {
        for (rf, _, updated) in &planned_writes {
            atomic_write(rf, updated.as_bytes())?;
        }

        if !no_reencrypt && !affected_files.is_empty() {
            reencrypted_count = reencrypt_files(config, &affected_files, !json)?;
        }

        let short_key: String = target_recipient.chars().take(16).collect();
        let commit_msg = if no_reencrypt {
            format!("Revoke recipient {short_key}… from .age-recipients.")
        } else {
            format!(
                "Revoke recipient {short_key}… and reencrypt {} affected entries.",
                reencrypted_count
            )
        };
        git_add_all_and_commit(config, &commit_msg)?;
    }

    let report = RevokeReport {
        dry_run,
        revoked_recipient: target_recipient.clone(),
        revoked_kind: classify_recipient(&target_recipient).to_string(),
        revoked_labels: labels_set.into_iter().collect(),
        affected_folders,
        reencrypted_count,
        entries_to_rotate,
        git_history_warning: find_git_dir(&config.store_dir, &config.store_dir).is_some(),
    };

    if json {
        let s = serde_json::to_string_pretty(&report)
            .map_err(|e| CliError::msg(format!("Error: failed to serialize revoke report: {e}")))?;
        println!("{s}");
    } else {
        let header = if report.dry_run {
            "Dry run — no files modified"
        } else {
            "Recipient revoked"
        };
        println!(
            "{header}: [{}] {}",
            report.revoked_kind, report.revoked_recipient
        );
        if !report.revoked_labels.is_empty() {
            println!("Labels: {}", report.revoked_labels.join(", "));
        }
        println!(
            "Affected folders ({}): {}",
            report.affected_folders.len(),
            report.affected_folders.join(", ")
        );
        if !report.dry_run {
            println!("Re-encrypted entries: {}", report.reencrypted_count);
        }
        println!();
        if report.entries_to_rotate.is_empty() {
            println!("Entries requiring rotation: 0");
        } else {
            println!(
                "Entries requiring credential rotation ({}):",
                report.entries_to_rotate.len()
            );
            for entry in &report.entries_to_rotate {
                println!("  - {entry}");
            }
        }
        if report.git_history_warning && !report.entries_to_rotate.is_empty() {
            println!();
            println!("Note: git history may still contain earlier ciphertexts encrypted to the revoked key. Rotate all listed credentials.");
        }
    }

    Ok(())
}

fn reencrypt_files(config: &Config, files: &[PathBuf], verbose: bool) -> Result<usize> {
    if files.is_empty() {
        return Ok(0);
    }
    let identities: Option<Vec<Box<dyn AgeIdentity>>> = if config.age_bin.is_none() {
        Some(load_identities(config)?)
    } else {
        None
    };

    let reencrypt_one = |file: &PathBuf| -> Result<()> {
        let rel = file
            .strip_prefix(&config.store_dir)
            .unwrap_or(file.as_path());
        let rel_dir = rel.parent().unwrap_or_else(|| Path::new(""));
        let display = rel
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches(".age")
            .to_string();
        let mut plain = decrypt_file_with(config, file, identities.as_deref())?;
        let res = encrypt_to_file(config, rel_dir, file, &plain);
        plain.zeroize();
        res?;
        if verbose {
            eprintln!("{display}: reencrypted");
        }
        Ok(())
    };

    let sequential = identities
        .as_deref()
        .map(has_plugin_identity)
        .unwrap_or(false);

    if sequential {
        for f in files {
            reencrypt_one(f)?;
        }
    } else {
        files.par_iter().try_for_each(reencrypt_one)?;
    }

    Ok(files.len())
}

pub fn classify_recipient(r: &str) -> &'static str {
    if r.starts_with("age1pq1") {
        "pq"
    } else if r.starts_with("age1tagpq1") {
        "tag-pq"
    } else if r.starts_with("age1tag1") {
        "tag-classic"
    } else if r.starts_with("age1se1") || r.starts_with("age1yubikey1") {
        "piv-p256"
    } else if r.starts_with("ssh-ed25519 ") || r.starts_with("ssh-rsa ") {
        "ssh"
    } else if r.starts_with("age1") {
        if passage_age::plugin::recipient_plugin_name(r).is_some() {
            "plugin"
        } else {
            "classic"
        }
    } else {
        "unknown"
    }
}

pub fn cmd_init(config: &Config, classic: bool, no_git: bool, recovery: bool) -> Result<()> {
    let rf = config.store_dir.join(".age-recipients");
    if config.identities_file.exists() && rf.exists() {
        return Err(CliError::msg(format!(
            "Error: identity file {} and store {} already exist. Refusing to overwrite.",
            config.identities_file.display(),
            config.store_dir.display()
        )));
    }

    let today = today_iso();
    let host = local_hostname();

    let (public_line, mode_label) = if config.identities_file.exists() {
        let derived = crate::crypto::recipients_from_identities_file(&config.identities_file)?;
        let matching = derived.iter().find(|r| {
            let is_pq = r.labels().contains("postquantum");
            if classic {
                !is_pq
            } else {
                is_pq
            }
        });
        let recipient = matching.ok_or_else(|| {
            CliError::msg(format!(
                "Error: existing identity file {} has no {} identity. Use {} or configure a separate identities file.",
                config.identities_file.display(),
                if classic { "classic X25519" } else { "post-quantum" },
                if classic { "without --classic" } else { "--classic" }
            ))
        })?;
        let label = if classic {
            "classic X25519 (reusing existing identity)"
        } else {
            "post-quantum mlkem768x25519 (reusing existing identity)"
        };
        (recipient.encoded(), label)
    } else {
        let (secret_line, public_line, mode_label) = if classic {
            let id = X25519Identity::generate();
            (id.encoded(), id.recipient().encoded(), "classic X25519")
        } else {
            let id = HybridIdentity::generate();
            (
                id.encoded(),
                id.recipient().encoded(),
                "post-quantum mlkem768x25519",
            )
        };

        if let Some(parent) = config.identities_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut id_content =
            format!("# created: {today}\n# public key: {public_line}\n{secret_line}\n");
        atomic_write(&config.identities_file, id_content.as_bytes())?;
        id_content.zeroize();
        (public_line, mode_label)
    };

    fs::create_dir_all(&config.store_dir)?;
    let mut rf_content = if rf.is_file() {
        fs::read_to_string(&rf)?
    } else {
        String::new()
    };
    if !rf_content.is_empty() && !rf_content.ends_with('\n') {
        rf_content.push('\n');
    }
    if !rf_content.lines().any(|l| l.trim() == public_line) {
        rf_content.push_str(&format!("# {host} ({today})\n{public_line}\n"));
    }

    let mut recovery_secret: Option<String> = None;
    if recovery {
        let (rec_sec, rec_pub) = if classic {
            let id = X25519Identity::generate();
            (id.encoded(), id.recipient().encoded())
        } else {
            let id = HybridIdentity::generate();
            (id.encoded(), id.recipient().encoded())
        };
        rf_content.push_str(&format!("# recovery ({today})\n{rec_pub}\n"));
        recovery_secret = Some(rec_sec);
    }

    atomic_write(&rf, rf_content.as_bytes())?;

    if !no_git && !config.store_dir.join(".git").exists() {
        git_init_store(config, &[])?;
    } else if !no_git {
        let _ = git_add_and_commit(config, &rf, "Initialize passage recipients.");
    }

    println!("Initialized {mode_label} Passage store:");
    println!("  Identity:   {}", config.identities_file.display());
    println!("  Store:      {}", config.store_dir.display());
    println!("  Public key: {public_line}");

    if let Some(mut rec) = recovery_secret {
        println!();
        println!("Recovery key (save offline — this will NOT be shown again):");
        println!("  {rec}");
        rec.zeroize();
    }

    Ok(())
}

/// Collects all `.age` files under `root`, skipping `.git` and `.extensions`.
fn collect_age_files(root: &Path, follow_links: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let walker = WalkDir::new(root).follow_links(follow_links).into_iter();
    for entry in walker.filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        name != ".git" && name != ".extensions"
    }) {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if !follow_links && entry.path_is_symlink() {
            continue;
        }
        if entry.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("age"))
                .unwrap_or(false)
        {
            out.push(path.to_path_buf());
        }
    }
    out.sort();
    out
}

fn prune_empty_parents(mut dir: Option<&Path>, stop_at: &Path) {
    while let Some(d) = dir {
        if d == stop_at || !d.starts_with(stop_at) {
            break;
        }
        if fs::remove_dir(d).is_err() {
            break;
        }
        dir = d.parent();
    }
}
