use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;

use clap::{Arg, Command, CommandFactory};
use clap_complete::Shell;
use walkdir::{DirEntry, WalkDir};

use crate::cli::{Cli, CompleteKind};
use crate::config::{Config, Result, StoresFile, stores_config_path};

/// Runs the hidden `passage __complete <kind>` helper used by shell completion scripts.
///
/// Always degrades silently (empty stdout, exit 0) when the store or config does not exist
/// so tab-completion never emits error noise into the user's prompt.
pub fn cmd_complete(store_flag: Option<&str>, kind: CompleteKind, describe: bool) -> Result<()> {
    let mut stdout = io::stdout().lock();
    write_complete_items(&mut stdout, store_flag, kind, describe)?;
    Ok(())
}

pub fn write_complete_items<W: Write>(out: &mut W, store_flag: Option<&str>, kind: CompleteKind, describe: bool) -> io::Result<()> {
    match kind {
        CompleteKind::Stores => write_store_completions(out, describe),
        CompleteKind::Entries | CompleteKind::Dirs | CompleteKind::Paths => {
            let Ok(config) = Config::resolve(store_flag) else {
                return Ok(());
            };
            if !config.store_dir.is_dir() {
                return Ok(());
            }
            write_path_completions(out, &config.store_dir, kind, describe)
        }
    }
}

fn write_store_completions<W: Write>(out: &mut W, describe: bool) -> io::Result<()> {
    let cfg_path = stores_config_path();
    let Ok(Some(file)) = StoresFile::load(&cfg_path) else {
        return Ok(());
    };
    for (name, profile) in &file.stores {
        if describe {
            let default_suffix = if file.default.as_deref() == Some(name.as_str()) { " (default)" } else { "" };
            let desc = sanitize_fish_desc(&format!("{}{default_suffix}", profile.path));
            writeln!(out, "{name}\t{desc}")?;
        } else {
            writeln!(out, "{name}")?;
        }
    }
    Ok(())
}

fn is_hidden_entry(entry: &DirEntry) -> bool {
    entry.file_name().to_str().is_some_and(|s| s.starts_with('.'))
}

fn write_path_completions<W: Write>(out: &mut W, store_dir: &Path, kind: CompleteKind, describe: bool) -> io::Result<()> {
    let mut entries = BTreeSet::new();
    let mut dirs = BTreeSet::new();

    for entry in WalkDir::new(store_dir).follow_links(true).into_iter().filter_entry(|e| e.depth() == 0 || !is_hidden_entry(e)).flatten() {
        if entry.depth() == 0 {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(store_dir) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if entry.file_type().is_dir() {
            if matches!(kind, CompleteKind::Dirs | CompleteKind::Paths) {
                dirs.insert(format!("{rel_str}/"));
            }
        } else if entry.file_type().is_file()
            && let Some(stripped) = rel_str.strip_suffix(".age")
            && matches!(kind, CompleteKind::Entries | CompleteKind::Paths)
        {
            entries.insert(stripped.to_string());
        }
    }

    match kind {
        CompleteKind::Entries => {
            for e in entries {
                writeln!(out, "{e}")?;
            }
        }
        CompleteKind::Dirs => {
            for d in dirs {
                if describe {
                    writeln!(out, "{d}\tfolder")?;
                } else {
                    writeln!(out, "{d}")?;
                }
            }
        }
        CompleteKind::Paths => {
            // Merge sorted dirs and entries so Fish displays related paths together cleanly.
            let mut merged: Vec<(String, bool)> = Vec::with_capacity(entries.len() + dirs.len());
            for d in dirs {
                merged.push((d, true));
            }
            for e in entries {
                merged.push((e, false));
            }
            merged.sort_by(|a, b| a.0.cmp(&b.0));
            for (path, is_dir) in merged {
                if describe && is_dir {
                    writeln!(out, "{path}\tfolder")?;
                } else {
                    writeln!(out, "{path}")?;
                }
            }
        }
        CompleteKind::Stores => unreachable!(),
    }
    Ok(())
}

fn sanitize_fish_desc(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}

fn fish_escape_single(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn zsh_escape_single(s: &str) -> String {
    s.replace('\'', "'\\''")
}

/// Generates shell completion scripts for `passage`.
///
/// Fish, Zsh, and Bash emit dynamic completions backed by `passage __complete` for store
/// entries, directories, and named stores (respecting `-s`/`--store`, `PASSAGE_DIR`, and
/// `stores.toml`), while excluding hidden internal subcommands.
pub fn generate_completions<W: Write>(shell: Shell, out: &mut W) -> io::Result<()> {
    match shell {
        Shell::Fish => generate_fish(out),
        Shell::Zsh => generate_zsh(out),
        Shell::Bash => generate_bash(out),
        other => {
            let mut cmd = Cli::command();
            clap_complete::generate(other, &mut cmd, "passage", out);
            Ok(())
        }
    }
}

fn subcommand_names(sub: &Command) -> Vec<&str> {
    let mut names = vec![sub.get_name()];
    names.extend(sub.get_visible_aliases());
    names
}

fn subcommand_about(sub: &Command) -> String {
    sub.get_about().map(|s| s.to_string()).unwrap_or_default()
}

fn visible_subcommands(cmd: &Command) -> Vec<&Command> {
    cmd.get_subcommands().filter(|s| !s.is_hide_set() && s.get_name() != "help").collect()
}

fn arg_takes_local_file(sub_path: &[&str], arg: &Arg) -> bool {
    matches!((sub_path, arg.get_id().as_str()), (["audit"], "offline") | (["stores", "add"], "identities_file" | "recipients_file"))
}

fn arg_dynamic_kind(sub_path: &[&str], arg: &Arg) -> Option<&'static str> {
    match (sub_path, arg.get_id().as_str()) {
        (_, "store") => Some("stores"),
        (["reencrypt"], "path") | (["recipients", "ls" | "check" | "add" | "rm"], "path") => Some("dirs"),
        _ => None,
    }
}

fn subcommand_positional_kind(sub_path: &[&str]) -> Option<&'static str> {
    match sub_path {
        ["show" | "edit" | "insert" | "generate" | "rm" | "mv" | "cp" | "audit"] => Some("paths"),
        ["otp" | "ask"] => Some("entries"),
        ["stores", "rm" | "default"] => Some("stores"),
        _ => None,
    }
}

fn emit_fish_arg<W: Write>(out: &mut W, cond: Option<&str>, sub_path: &[&str], arg: &Arg) -> io::Result<()> {
    if arg.is_hide_set() || arg.is_positional() {
        return Ok(());
    }
    let short = arg.get_short();
    let long = arg.get_long();
    if short.is_none() && long.is_none() {
        return Ok(());
    }

    write!(out, "complete -c passage")?;
    if let Some(c) = cond {
        write!(out, " -n '{c}'")?;
    }
    if let Some(s) = short {
        write!(out, " -s {s}")?;
    }
    if let Some(l) = long {
        write!(out, " -l {l}")?;
    }

    let takes_value = arg.get_action().takes_values();
    let require_equals = arg.is_require_equals_set();
    // Flags like `show -c/--clip` and `-q/--qrcode` only take a value via `=` (`-c=2`).
    // Omitting `-r` lets Fish complete entry paths directly after `passage show -c <TAB>`.
    if takes_value && !require_equals {
        if arg_takes_local_file(sub_path, arg) {
            write!(out, " -r -F")?;
        } else if let Some(kind) = arg_dynamic_kind(sub_path, arg) {
            write!(out, " -r -f -a '(__fish_passage_complete {kind})'")?;
        } else {
            let possible: Vec<String> = arg.get_possible_values().into_iter().filter(|v| !v.is_hide_set()).map(|v| v.get_name().to_string()).collect();
            if !possible.is_empty() {
                write!(out, " -r -f -a '{}'", possible.join(" "))?;
            } else {
                write!(out, " -r -f")?;
            }
        }
    }

    if let Some(help) = arg.get_help() {
        let desc = fish_escape_single(&sanitize_fish_desc(&help.to_string()));
        if !desc.is_empty() {
            write!(out, " -d '{desc}'")?;
        }
    }
    writeln!(out)
}

fn generate_fish<W: Write>(out: &mut W) -> io::Result<()> {
    let mut cmd = Cli::command();
    cmd.build();

    writeln!(
        out,
        r#"# Dynamic Fish completions for passage
complete -c passage -f

function __fish_passage_store_args
    set -l cmd (commandline -opc)
    set -e cmd[1]
    set -l i 1
    while test $i -le (count $cmd)
        set -l tok $cmd[$i]
        switch $tok
            case -s --store
                set -l next (math $i + 1)
                if test $next -le (count $cmd)
                    printf '%s\n' -s $cmd[$next]
                end
                return 0
            case '--store=*'
                printf '%s\n' -s (string replace -- '--store=' '' $tok)
                return 0
            case '-s*'
                if test (string length -- $tok) -gt 2
                    printf '%s\n' -s (string sub -s 3 -- $tok)
                    return 0
                end
        end
        set i (math $i + 1)
    end
end

function __fish_passage_complete -a kind
    if test "$kind" = stores
        command passage __complete stores --describe 2>/dev/null
    else
        set -l store_args (__fish_passage_store_args)
        command passage $store_args __complete $kind --describe 2>/dev/null
    end
end

function __fish_passage_subcommand
    set -l cmd (commandline -opc)
    set -e cmd[1]
    set -l i 1
    while test $i -le (count $cmd)
        set -l tok $cmd[$i]
        switch $tok
            case -s --store
                if test $i -eq (count $cmd)
                    return 2
                end
                set i (math $i + 2)
                continue
            case '-s*' '--store=*' -h --help -V --version
                set i (math $i + 1)
                continue
            case '--'
                return 1
            case -c '-c*' --clip '--clip=*' -q '-q*' --qrcode '--qrcode=*'
                echo show
                return 0
            case '-*'
                set i (math $i + 1)
                continue
            case '*'
                printf '%s\n' $tok
                return 0
        end
    end
    return 1
end

function __fish_passage_needs_command
    __fish_passage_subcommand >/dev/null
    test $status -eq 1
end

function __fish_passage_using_subcommand
    set -l sub (__fish_passage_subcommand)
    test $status -eq 0
    and contains -- $sub $argv
end

function __fish_passage_nested_subcommand
    set -l cmd (commandline -opc)
    set -e cmd[1]
    set -l i 1
    set -l found_first 0
    while test $i -le (count $cmd)
        set -l tok $cmd[$i]
        switch $tok
            case -s --store -p --path --comment --identities --recipients-file
                if test $i -eq (count $cmd)
                    return 2
                end
                set i (math $i + 2)
                continue
            case '-*'
                set i (math $i + 1)
                continue
            case '*'
                if test $found_first -eq 0
                    set found_first 1
                else
                    echo $tok
                    return 0
                end
        end
        set i (math $i + 1)
    end
    return 1
end

function __fish_passage_needs_nested_subcommand
    __fish_passage_using_subcommand $argv
    or return 1
    __fish_passage_nested_subcommand >/dev/null
    test $status -eq 1
end

function __fish_passage_using_nested_subcommand
    set -l sep (contains -i -- -- $argv)
    or return 1
    set -l parents $argv[1..(math $sep - 1)]
    set -l children $argv[(math $sep + 1)..-1]
    __fish_passage_using_subcommand $parents
    or return 1
    set -l nested (__fish_passage_nested_subcommand)
    test $status -eq 0
    and contains -- $nested $children
end

function __fish_passage_git_complete
    set -l cmd (commandline -opc)
    set -e cmd[1]
    set -l git_args
    set -l seen_git 0
    set -l i 1
    while test $i -le (count $cmd)
        set -l tok $cmd[$i]
        if test $seen_git -eq 0
            switch $tok
                case -s --store
                    set i (math $i + 2)
                    continue
                case git
                    set seen_git 1
            end
        else
            set -a git_args $tok
        end
        set i (math $i + 1)
    end
    set -l line "git "
    if test (count $git_args) -gt 0
        set line "$line"(string join ' ' -- (string escape -- $git_args))" "
    end
    set line "$line"(commandline -ct)
    complete -C "$line"
end
"#
    )?;

    // Global -s/--store is valid anywhere (before or after a subcommand).
    if let Some(store_arg) = cmd.get_arguments().find(|a| a.get_id() == "store") {
        emit_fish_arg(out, None, &[], store_arg)?;
    }
    // Top-level flags (-h/--help, -V/--version) and implicit show flags (-c/--clip, -q/--qrcode).
    for arg in cmd.get_arguments() {
        if arg.get_id() == "store" {
            continue;
        }
        emit_fish_arg(out, Some("__fish_passage_needs_command"), &[], arg)?;
    }
    if let Some(show_cmd) = cmd.get_subcommands().find(|s| s.get_name() == "show") {
        for arg in show_cmd.get_arguments() {
            if matches!(arg.get_id().as_str(), "clip" | "qrcode") {
                emit_fish_arg(out, Some("__fish_passage_needs_command"), &["show"], arg)?;
            }
        }
    }

    // Top-level implicit `show` entries & folders.
    writeln!(out, "complete -c passage -n '__fish_passage_needs_command' -f -a '(__fish_passage_complete paths)'")?;

    // Top-level visible subcommands (and visible aliases).
    let subs = visible_subcommands(&cmd);
    for sub in &subs {
        let desc = fish_escape_single(&sanitize_fish_desc(&subcommand_about(sub)));
        for name in subcommand_names(sub) {
            writeln!(out, "complete -c passage -n '__fish_passage_needs_command' -f -a '{name}' -d '{desc}'")?;
        }
    }
    writeln!(out, "complete -c passage -n '__fish_passage_needs_command' -f -a 'help' -d 'Print this message or the help of the given subcommand(s)'")?;
    writeln!(out)?;

    // Per-subcommand flags, nested subcommands, and positional completions.
    for sub in &subs {
        let names = subcommand_names(sub).join(" ");
        let sub_name = sub.get_name();
        let nested_subs = visible_subcommands(sub);

        if nested_subs.is_empty() {
            let cond = format!("__fish_passage_using_subcommand {names}");
            for arg in sub.get_arguments() {
                if arg.get_id() == "store" {
                    continue;
                }
                emit_fish_arg(out, Some(&cond), &[sub_name], arg)?;
            }

            if sub_name == "git" {
                writeln!(out, "complete -c passage -n '{cond}' -f -a '(__fish_passage_git_complete)'")?;
            } else if let Some(kind) = subcommand_positional_kind(&[sub_name]) {
                writeln!(out, "complete -c passage -n '{cond}' -f -a '(__fish_passage_complete {kind})'")?;
            } else {
                // Emit positional ValueEnum candidates (e.g. `passage completions <shell>`).
                for arg in sub.get_positionals() {
                    let possible: Vec<String> = arg.get_possible_values().into_iter().filter(|v| !v.is_hide_set()).map(|v| v.get_name().to_string()).collect();
                    if !possible.is_empty() {
                        writeln!(out, "complete -c passage -n '{cond}' -f -a '{}'", possible.join(" "))?;
                    }
                }
            }
        } else {
            let parent_cond = format!("__fish_passage_needs_nested_subcommand {names}");
            for arg in sub.get_arguments() {
                if arg.get_id() == "store" {
                    continue;
                }
                emit_fish_arg(out, Some(&parent_cond), &[sub_name], arg)?;
            }
            for child in &nested_subs {
                let desc = fish_escape_single(&sanitize_fish_desc(&subcommand_about(child)));
                for cname in subcommand_names(child) {
                    writeln!(out, "complete -c passage -n '{parent_cond}' -f -a '{cname}' -d '{desc}'")?;
                }
            }
            writeln!(out, "complete -c passage -n '{parent_cond}' -f -a 'help' -d 'Print this message or the help of the given subcommand(s)'")?;

            for child in &nested_subs {
                let child_name = child.get_name();
                let child_names = subcommand_names(child).join(" ");
                let child_cond = format!("__fish_passage_using_nested_subcommand {names} -- {child_names}");
                for arg in child.get_arguments() {
                    if arg.get_id() == "store" {
                        continue;
                    }
                    emit_fish_arg(out, Some(&child_cond), &[sub_name, child_name], arg)?;
                }
                if let Some(kind) = subcommand_positional_kind(&[sub_name, child_name]) {
                    writeln!(out, "complete -c passage -n '{child_cond}' -f -a '(__fish_passage_complete {kind})'")?;
                } else if sub_name == "stores" && child_name == "add" {
                    // `passage stores add <name> <path>` accepts a local filesystem directory path.
                    writeln!(out, "complete -c passage -n '{child_cond}' -F")?;
                }
            }
        }
        writeln!(out)?;
    }

    // `passage help <subcommand>`
    for sub in &subs {
        let desc = fish_escape_single(&sanitize_fish_desc(&subcommand_about(sub)));
        let name = sub.get_name();
        writeln!(out, "complete -c passage -n '__fish_passage_using_subcommand help' -f -a '{name}' -d '{desc}'")?;
    }

    Ok(())
}

fn generate_zsh<W: Write>(out: &mut W) -> io::Result<()> {
    let mut cmd = Cli::command();
    cmd.build();
    let subs = visible_subcommands(&cmd);

    writeln!(
        out,
        r#"#compdef passage

_passage_store_args() {{
    local i=2
    while (( i < $#words )); do
        case "$words[$i]" in
            -s|--store)
                if (( i + 1 <= $#words )); then
                    reply=(-s "$words[$((i + 1))]")
                    return 0
                fi
                ;;
            --store=*)
                reply=(-s "${{words[$i]#--store=}}")
                return 0
                ;;
            -s?*)
                reply=(-s "${{words[$i]#-s}}")
                return 0
                ;;
        esac
        (( i++ ))
    done
    reply=()
}}

_passage_complete_stores() {{
    local -a stores
    stores=(${{(f)"$(command passage __complete stores 2>/dev/null)"}})
    _describe -t stores 'store' stores
}}

_passage_complete_paths() {{
    local -a reply entries
    _passage_store_args
    entries=(${{(f)"$(command passage "${{reply[@]}}" __complete paths 2>/dev/null)"}})
    compadd -Q -a entries
}}

_passage_complete_entries() {{
    local -a reply entries
    _passage_store_args
    entries=(${{(f)"$(command passage "${{reply[@]}}" __complete entries 2>/dev/null)"}})
    compadd -Q -a entries
}}

_passage_complete_dirs() {{
    local -a reply dirs
    _passage_store_args
    dirs=(${{(f)"$(command passage "${{reply[@]}}" __complete dirs 2>/dev/null)"}})
    compadd -Q -a dirs
}}

_passage() {{
    local context state line
    local -a commands

    commands=("#
    )?;

    for sub in &subs {
        let desc = zsh_escape_single(&sanitize_fish_desc(&subcommand_about(sub)));
        for name in subcommand_names(sub) {
            writeln!(out, "        '{name}:{desc}'")?;
        }
    }
    writeln!(out, "        'help:Print this message or the help of the given subcommand(s)'")?;

    writeln!(
        out,
        r#"    )

    _arguments -C \
        '(-s --store)'{{-s,--store}}'[Select a named password store from stores.toml]:store:_passage_complete_stores' \
        '(-c --clip -q --qrcode)'{{-c,--clip}}'[Copy password to clipboard]' \
        '(-c --clip -q --qrcode)'{{-q,--qrcode}}'[Render password as QR code]' \
        '(-h --help)'{{-h,--help}}'[Print help]' \
        '(-V --version)'{{-V,--version}}'[Print version]' \
        '1: :->command_or_entry' \
        '*::arg:->args'

    case "$state" in
        command_or_entry)
            _describe -t commands 'passage command' commands
            _passage_complete_paths
            ;;
        args)
            case "$line[1]" in
                show|ls|list)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-c --clip -q --qrcode)'{{-c,--clip}}'[Copy password to clipboard]' \
                        '(-c --clip -q --qrcode)'{{-q,--qrcode}}'[Render password as QR code]' \
                        '1:entry:_passage_complete_paths'
                    ;;
                edit)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '1:entry:_passage_complete_paths'
                    ;;
                otp)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-c --clip)'{{-c,--clip}}'[Copy OTP code to clipboard]' \
                        '(-q --qrcode)'{{-q,--qrcode}}'[Display OTP code as QR code]' \
                        '1:entry:_passage_complete_entries'
                    ;;
                insert|add)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-e --echo -m --multiline)'{{-e,--echo}}'[Echo password during entry]' \
                        '(-e --echo -m --multiline)'{{-m,--multiline}}'[Read multiline entry until EOF]' \
                        '(-f --force)'{{-f,--force}}'[Overwrite existing entry]' \
                        '1:entry:_passage_complete_paths'
                    ;;
                generate)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-n --no-symbols)'{{-n,--no-symbols}}'[Do not include punctuation symbols]' \
                        '(-c --clip -q --qrcode)'{{-c,--clip}}'[Copy generated password to clipboard]' \
                        '(-c --clip -q --qrcode)'{{-q,--qrcode}}'[Display generated password as QR code]' \
                        '(-i --in-place -f --force)'{{-i,--in-place}}'[Replace only first line]' \
                        '(-i --in-place -f --force)'{{-f,--force}}'[Overwrite existing entry]' \
                        '--words[Generate diceware passphrase of N words]:words:' \
                        '1:entry:_passage_complete_paths'
                    ;;
                rm|delete|remove)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-r --recursive)'{{-r,--recursive}}'[Delete directory recursively]' \
                        '(-f --force)'{{-f,--force}}'[Do not prompt before deleting]' \
                        '1:entry:_passage_complete_paths'
                    ;;
                mv|rename|cp|copy)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-f --force)'{{-f,--force}}'[Overwrite destination without prompting]' \
                        '1:source:_passage_complete_paths' \
                        '2:destination:_passage_complete_paths'
                    ;;
                reencrypt)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-p --path)'{{-p,--path}}'[Optional subfolder to re-encrypt]:folder:_passage_complete_dirs'
                    ;;
                audit)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '(-b --breach)'{{-b,--breach}}'[Opt-in online breach check via HIBP]' \
                        '--hibp-url[Custom HIBP range API URL]:url:' \
                        '--offline[Local sorted HIBP SHA-1 dump file]:file:_files' \
                        '--skip-2fa[Omit missing-2FA hints]' \
                        '--json[Output machine-readable JSON]' \
                        '--fail-on[Exit non-zero at or above severity]:severity:(critical high medium low info)' \
                        '1:path:_passage_complete_paths'
                    ;;
                ask)
                    _arguments \
                        '(-s --store)'{{-s,--store}}'[Select a named password store]:store:_passage_complete_stores' \
                        '--otp[Request a TOTP/OTP code]' \
                        '(-f --field)'{{-f,--field}}'[Request a specific named field]:field:' \
                        '(-c --clip)'{{-c,--clip}}'[Copy received secret to clipboard]' \
                        '(-p --print)'{{-p,--print}}'[Print received secret to stdout]' \
                        '(-n --no-newline)'{{-n,--no-newline}}'[Omit trailing newline]' \
                        '--qr-ascii[Render QR code using pure ASCII]' \
                        '--print-url[Print raw URL to stderr]' \
                        '--relay[Custom relay base URL]:url:' \
                        '--timeout[Timeout in seconds]:seconds:' \
                        '1:query:_passage_complete_entries'
                    ;;
                pair)
                    _arguments \
                        '--classic[Offer classic X25519 candidate key]' \
                        '--no-reencrypt[Do not re-encrypt after pairing]' \
                        '--no-push[Do not push to git remote]' \
                        '(-y --yes)'{{-y,--yes}}'[Skip confirmation prompts]' \
                        '--qr-ascii[Render QR code using pure ASCII]' \
                        '--print-url[Print raw pairing URL to stderr]' \
                        '--relay[Custom relay base URL]:url:' \
                        '--timeout[Timeout in seconds]:seconds:'
                    ;;
                init)
                    _arguments \
                        '--classic[Generate classic X25519 identity]' \
                        '--no-git[Skip git repository initialization]' \
                        '--recovery[Also generate an offline recovery keypair]'
                    ;;
                completions)
                    _arguments '1:shell:(bash elvish fish powershell zsh)'
                    ;;
                recipients)
                    local -a rcmds
                    rcmds=(
                        'ls:List configured recipients and their types'
                        'list:List configured recipients and their types'
                        'check:Validate .age-recipients'
                        'add:Add a recipient to .age-recipients'
                        'rm:Remove a recipient from .age-recipients'
                        'delete:Remove a recipient from .age-recipients'
                        'remove:Remove a recipient from .age-recipients'
                        'revoke:Offboard/revoke a recipient across all .age-recipients files'
                    )
                    _arguments -C \
                        '1: :->rcmd' \
                        '*::rarg:->rargs'
                    case "$state" in
                        rcmd) _describe -t rcmds 'recipients subcommand' rcmds ;;
                        rargs)
                            case "$line[1]" in
                                ls|list|check)
                                    _arguments '(-p --path)'{{-p,--path}}'[Optional subfolder]:folder:_passage_complete_dirs'
                                    ;;
                                add)
                                    _arguments \
                                        '--comment[Optional comment line]:comment:' \
                                        '--reencrypt[Re-encrypt store after adding]' \
                                        '(-p --path)'{{-p,--path}}'[Optional subfolder]:folder:_passage_complete_dirs'
                                    ;;
                                rm|delete|remove)
                                    _arguments \
                                        '--reencrypt[Re-encrypt store after removing]' \
                                        '(-p --path)'{{-p,--path}}'[Optional subfolder]:folder:_passage_complete_dirs'
                                    ;;
                                revoke)
                                    _arguments \
                                        '--dry-run[Preview affected folders and entries]' \
                                        '--no-reencrypt[Remove without re-encrypting]' \
                                        '--json[Output machine-readable JSON]'
                                    ;;
                            esac
                            ;;
                    esac
                    ;;
                stores|store)
                    local -a scmds
                    scmds=(
                        'ls:List configured named stores'
                        'list:List configured named stores'
                        'add:Add or update a named store in stores.toml'
                        'rm:Remove a named store from stores.toml'
                        'delete:Remove a named store from stores.toml'
                        'remove:Remove a named store from stores.toml'
                        'default:Set the default store in stores.toml'
                    )
                    _arguments -C \
                        '1: :->scmd' \
                        '*::sarg:->sargs'
                    case "$state" in
                        scmd) _describe -t scmds 'stores subcommand' scmds ;;
                        sargs)
                            case "$line[1]" in
                                rm|delete|remove|default)
                                    _arguments '1:store:_passage_complete_stores'
                                    ;;
                                add)
                                    _arguments \
                                        '--identities[Optional identities file override]:file:_files' \
                                        '--recipients-file[Optional recipients file override]:file:_files' \
                                        '--default[Mark this store as the default]' \
                                        '1:name:' \
                                        '2:path:_files -/'
                                    ;;
                            esac
                            ;;
                    esac
                    ;;
            esac
            ;;
    esac
}}

if [ "$funcstack[1]" = "_passage" ]; then
    _passage "$@"
else
    compdef _passage passage
fi
"#
    )
}

fn generate_bash<W: Write>(out: &mut W) -> io::Result<()> {
    let mut cmd = Cli::command();
    cmd.build();
    let subs = visible_subcommands(&cmd);
    let mut top_cmds: Vec<&str> = Vec::new();
    for sub in &subs {
        top_cmds.extend(subcommand_names(sub));
    }
    top_cmds.push("help");
    let top_cmds_str = top_cmds.join(" ");

    writeln!(
        out,
        r#"# Dynamic Bash completions for passage
_passage_store_args() {{
    local i
    for (( i = 1; i < COMP_CWORD; i++ )); do
        case "${{COMP_WORDS[$i]}}" in
            -s|--store)
                if (( i + 1 < COMP_CWORD )); then
                    _PASSAGE_STORE_ARGS=(-s "${{COMP_WORDS[$((i + 1))]}}")
                    return 0
                fi
                ;;
            --store=*)
                _PASSAGE_STORE_ARGS=(-s "${{COMP_WORDS[$i]#--store=}}")
                return 0
                ;;
            -s?*)
                _PASSAGE_STORE_ARGS=(-s "${{COMP_WORDS[$i]#-s}}")
                return 0
                ;;
        esac
    done
    _PASSAGE_STORE_ARGS=()
}}

_passage() {{
    local cur prev
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    local _PASSAGE_STORE_ARGS=()
    _passage_store_args

    case "$prev" in
        -s|--store)
            COMPREPLY=( $(compgen -W "$(command passage __complete stores 2>/dev/null)" -- "$cur") )
            return 0
            ;;
        -p|--path)
            COMPREPLY=( $(compgen -W "$(command passage "${{_PASSAGE_STORE_ARGS[@]}}" __complete dirs 2>/dev/null)" -- "$cur") )
            return 0
            ;;
        --fail-on)
            COMPREPLY=( $(compgen -W "critical high medium low info" -- "$cur") )
            return 0
            ;;
        --offline|--identities|--recipients-file)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return 0
            ;;
    esac

    # Find first subcommand after optional leading -s/--store.
    local sub="" sub2="" i=1
    while (( i < COMP_CWORD )); do
        case "${{COMP_WORDS[$i]}}" in
            -s|--store)
                (( i += 2 ))
                continue
                ;;
            -s*|--store=*|-h|--help|-V|--version)
                (( i++ ))
                continue
                ;;
            -c|-c*|--clip|--clip=*|-q|-q*|--qrcode|--qrcode=*)
                sub="show"
                break
                ;;
            -*)
                (( i++ ))
                continue
                ;;
            *)
                sub="${{COMP_WORDS[$i]}}"
                (( i++ ))
                break
                ;;
        esac
    done

    if [[ -z "$sub" ]]; then
        if [[ "$cur" == -* ]]; then
            COMPREPLY=( $(compgen -W "-s --store -c --clip -q --qrcode -h --help -V --version" -- "$cur") )
        else
            local paths
            paths="$(command passage "${{_PASSAGE_STORE_ARGS[@]}}" __complete paths 2>/dev/null)"
            COMPREPLY=( $(compgen -W "{top_cmds_str} $paths" -- "$cur") )
        fi
        return 0
    fi

    case "$sub" in
        show|ls|list)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "-c --clip -q --qrcode -s --store -h --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$(command passage "${{_PASSAGE_STORE_ARGS[@]}}" __complete paths 2>/dev/null)" -- "$cur") )
            fi
            ;;
        edit|rm|delete|remove|mv|rename|cp|copy|insert|add|generate)
            COMPREPLY=( $(compgen -W "$(command passage "${{_PASSAGE_STORE_ARGS[@]}}" __complete paths 2>/dev/null)" -- "$cur") )
            ;;
        otp|ask)
            COMPREPLY=( $(compgen -W "$(command passage "${{_PASSAGE_STORE_ARGS[@]}}" __complete entries 2>/dev/null)" -- "$cur") )
            ;;
        audit)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "-b --breach --hibp-url --offline --skip-2fa --json --fail-on -s --store -h --help" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$(command passage "${{_PASSAGE_STORE_ARGS[@]}}" __complete paths 2>/dev/null)" -- "$cur") )
            fi
            ;;
        reencrypt)
            COMPREPLY=( $(compgen -W "-p --path -s --store -h --help" -- "$cur") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash elvish fish powershell zsh" -- "$cur") )
            ;;
        recipients)
            while (( i < COMP_CWORD )); do
                case "${{COMP_WORDS[$i]}}" in
                    -*) (( i++ )) ;;
                    *) sub2="${{COMP_WORDS[$i]}}"; break ;;
                esac
            done
            if [[ -z "$sub2" ]]; then
                COMPREPLY=( $(compgen -W "ls list check add rm delete remove revoke help" -- "$cur") )
            fi
            ;;
        stores|store)
            while (( i < COMP_CWORD )); do
                case "${{COMP_WORDS[$i]}}" in
                    -*) (( i++ )) ;;
                    *) sub2="${{COMP_WORDS[$i]}}"; break ;;
                esac
            done
            if [[ -z "$sub2" ]]; then
                COMPREPLY=( $(compgen -W "ls list add rm delete remove default help" -- "$cur") )
            elif [[ "$sub2" == "rm" || "$sub2" == "delete" || "$sub2" == "remove" || "$sub2" == "default" ]]; then
                COMPREPLY=( $(compgen -W "$(command passage __complete stores 2>/dev/null)" -- "$cur") )
            elif [[ "$sub2" == "add" ]]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            fi
            ;;
    esac
}}

complete -F _passage passage
"#
    )
}
