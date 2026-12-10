use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::{CliError, Config, Result};

const GIT_ENV_UNSET: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_NAMESPACE",
    "GIT_INDEX_FILE",
    "GIT_INDEX_VERSION",
    "GIT_OBJECT_DIRECTORY",
    "GIT_COMMON_DIR",
];

fn git_cmd(store_dir: &Path, work_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for key in GIT_ENV_UNSET {
        cmd.env_remove(key);
    }
    if let Some(parent) = store_dir.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", parent);
    }
    cmd.arg("-C").arg(work_dir);
    cmd
}

/// Finds the innermost git work tree containing `target` inside `store_dir`.
pub fn find_git_dir(store_dir: &Path, target: &Path) -> Option<PathBuf> {
    let mut dir = if target.is_dir() {
        target.to_path_buf()
    } else {
        target.parent().unwrap_or(store_dir).to_path_buf()
    };
    while !dir.is_dir() && dir.starts_with(store_dir) {
        match dir.parent() {
            Some(p) => dir = p.to_path_buf(),
            None => break,
        }
    }
    if !dir.is_dir() {
        return None;
    }
    let output = git_cmd(store_dir, &dir)
        .args(["rev-parse", "--is-inside-work-tree"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "true" {
        Some(dir)
    } else {
        None
    }
}

/// Stages `path` and commits with `message` if `path` is inside a git repo and has changes.
pub fn git_add_and_commit(config: &Config, path: &Path, message: &str) -> Result<()> {
    let Some(git_dir) = find_git_dir(&config.store_dir, path) else {
        return Ok(());
    };
    let status = git_cmd(&config.store_dir, &git_dir)
        .arg("add")
        .arg(path)
        .status()?;
    if !status.success() {
        return Ok(());
    }
    let porcelain = git_cmd(&config.store_dir, &git_dir)
        .args(["status", "--porcelain"])
        .arg(path)
        .output()?;
    if porcelain.stdout.is_empty() {
        return Ok(());
    }
    git_commit(&config.store_dir, &git_dir, message)
}

/// Stages all changes in `store_dir` and commits if anything changed.
pub fn git_add_all_and_commit(config: &Config, message: &str) -> Result<()> {
    git_add_and_commit(config, &config.store_dir, message)
}

/// Removes `path` from git index and commits.
pub fn git_rm_and_commit(config: &Config, path: &Path, message: &str) -> Result<()> {
    let Some(git_dir) = find_git_dir(&config.store_dir, path) else {
        return Ok(());
    };
    let _ = git_cmd(&config.store_dir, &git_dir)
        .args(["rm", "-qr"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let porcelain = git_cmd(&config.store_dir, &git_dir)
        .args(["status", "--porcelain"])
        .output()?;
    if porcelain.stdout.is_empty() {
        return Ok(());
    }
    git_commit(&config.store_dir, &git_dir, message)
}

pub fn git_commit(store_dir: &Path, git_dir: &Path, message: &str) -> Result<()> {
    let output = git_cmd(store_dir, git_dir)
        .args(["commit", "-m", message])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Ignore "nothing to commit"
        if stdout.contains("nothing to commit") || stderr.contains("nothing to commit") {
            return Ok(());
        }
        return Err(CliError::msg(format!(
            "Error: git commit failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

/// Configures `.gitattributes` and local `diff.age.*` settings on an initialized git store.
pub fn configure_age_diff(config: &Config) -> Result<()> {
    let gitattributes = config.store_dir.join(".gitattributes");
    if !gitattributes.exists() {
        fs::write(&gitattributes, "*.age diff=age\n")?;
        let _ = git_add_and_commit(
            config,
            &gitattributes,
            "Configure git repository for age file diff.",
        );
    }
    let _ = git_cmd(&config.store_dir, &config.store_dir)
        .args(["config", "--local", "diff.age.binary", "true"])
        .status();
    let age_bin = config.age_bin.as_deref().unwrap_or("age");
    let textconv = format!("{age_bin} -d -i {}", config.identities_file.display());
    let _ = git_cmd(&config.store_dir, &config.store_dir)
        .args(["config", "--local", "diff.age.textconv", &textconv])
        .status();
    Ok(())
}

/// Initializes a git repository in `config.store_dir` and configures age diff.
pub fn git_init_store(config: &Config, extra_args: &[String]) -> Result<()> {
    fs::create_dir_all(&config.store_dir)?;
    let mut cmd = git_cmd(&config.store_dir, &config.store_dir);
    cmd.arg("init");
    for arg in extra_args {
        cmd.arg(arg);
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(CliError::msg("Error: git init failed."));
    }
    let _ = git_add_and_commit(
        config,
        &config.store_dir,
        "Add current contents of password store.",
    );
    configure_age_diff(config)?;
    Ok(())
}

/// Returns `git remote get-url origin` if the store is a git repository with an `origin` remote.
pub fn git_remote_origin(config: &Config) -> Option<String> {
    let git_dir = find_git_dir(&config.store_dir, &config.store_dir)?;
    let output = git_cmd(&config.store_dir, &git_dir)
        .args(["remote", "get-url", "origin"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if url.is_empty() {
        None
    } else {
        Some(url)
    }
}

/// Clones `remote` into `config.store_dir` (optionally checking out `branch`) and configures age diff.
pub fn git_clone_store(config: &Config, remote: &str, branch: Option<&str>) -> Result<()> {
    if let Some(parent) = config.store_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut cmd = Command::new("git");
    for key in GIT_ENV_UNSET {
        cmd.env_remove(key);
    }
    cmd.arg("clone");
    if let Some(b) = branch.filter(|b| !b.is_empty()) {
        cmd.args(["-b", b]);
    }
    cmd.arg(remote).arg(&config.store_dir);
    let status = cmd.status()?;
    if !status.success() {
        // Fallback without -b in case default branch name differs
        if branch.is_some() {
            let mut fallback = Command::new("git");
            for key in GIT_ENV_UNSET {
                fallback.env_remove(key);
            }
            let st2 = fallback
                .arg("clone")
                .arg(remote)
                .arg(&config.store_dir)
                .status()?;
            if !st2.success() {
                return Err(CliError::msg(format!("Error: git clone {remote} failed.")));
            }
        } else {
            return Err(CliError::msg(format!("Error: git clone {remote} failed.")));
        }
    }
    configure_age_diff(config)?;
    Ok(())
}

/// Runs `git push` in `config.store_dir`.
pub fn git_push(config: &Config) -> Result<()> {
    let Some(git_dir) = find_git_dir(&config.store_dir, &config.store_dir) else {
        return Ok(());
    };
    let status = git_cmd(&config.store_dir, &git_dir).arg("push").status()?;
    if !status.success() {
        return Err(CliError::msg("Error: git push failed."));
    }
    Ok(())
}

/// Implements `passage git <args...>`.
pub fn cmd_git(config: &Config, args: &[String]) -> Result<()> {
    if args.is_empty() {
        return Err(CliError::msg("Usage: passage git git-command-args..."));
    }
    if args[0] == "init" {
        return git_init_store(config, &args[1..]);
    }
    let Some(git_dir) = find_git_dir(&config.store_dir, &config.store_dir) else {
        return Err(CliError::msg(
            "Error: the password store is not a git repository. Try \"passage git init\".",
        ));
    };
    let status = git_cmd(&config.store_dir, &git_dir).args(args).status()?;
    if !status.success() {
        return Err(CliError::msg(format!(
            "git exited with status {}",
            status.code().unwrap_or(1)
        )));
    }
    Ok(())
}
