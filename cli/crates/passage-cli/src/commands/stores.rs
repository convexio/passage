use crate::cli::StoresCommand;
use crate::config::{
    expand_tilde, home_dir, stores_config_path, validate_store_name, CliError, Result,
    StoreProfile, StoresFile,
};

pub fn cmd_stores(action: Option<StoresCommand>) -> Result<()> {
    match action.unwrap_or(StoresCommand::Ls) {
        StoresCommand::Ls => cmd_stores_ls(),
        StoresCommand::Add {
            name,
            path,
            identities_file,
            recipients_file,
            default,
        } => cmd_stores_add(&name, path, identities_file, recipients_file, default),
        StoresCommand::Rm { name } => cmd_stores_rm(&name),
        StoresCommand::Default { name } => cmd_stores_default(&name),
    }
}

fn cmd_stores_ls() -> Result<()> {
    let cfg_path = stores_config_path();
    let Some(file) = StoresFile::load(&cfg_path)? else {
        println!("No stores configured in {}.", cfg_path.display());
        println!("Add one with: passage stores add <name> <path> [--default]");
        return Ok(());
    };

    if file.stores.is_empty() {
        println!("No stores configured in {}.", cfg_path.display());
        return Ok(());
    }

    let home = home_dir();
    for (name, profile) in &file.stores {
        let is_default = file.default.as_deref() == Some(name.as_str());
        let marker = if is_default { "*" } else { " " };
        let resolved = expand_tilde(&profile.path, &home);
        let status = if resolved.is_dir() { "" } else { " [missing]" };
        if let Some(ref id_file) = profile.identities_file {
            println!(
                "{marker} {name}\t{}{status}\t(identities: {id_file})",
                profile.path
            );
        } else {
            println!("{marker} {name}\t{}{status}", profile.path);
        }
    }
    Ok(())
}

fn cmd_stores_add(
    name: &str,
    path: String,
    identities_file: Option<String>,
    recipients_file: Option<String>,
    make_default: bool,
) -> Result<()> {
    validate_store_name(name)?;
    let cfg_path = stores_config_path();
    let mut file = StoresFile::load(&cfg_path)?.unwrap_or_default();

    let existed = file.stores.contains_key(name);
    let was_empty = file.stores.is_empty();
    file.stores.insert(
        name.to_string(),
        StoreProfile {
            path: path.clone(),
            identities_file,
            recipients_file,
            recipients: None,
        },
    );
    if make_default || (was_empty && file.default.is_none()) {
        file.default = Some(name.to_string());
    }

    file.save(&cfg_path)?;
    let verb = if existed { "Updated" } else { "Added" };
    let suffix = if file.default.as_deref() == Some(name) {
        " (default)"
    } else {
        ""
    };
    println!(
        "{verb} store '{name}' -> {path}{suffix} in {}",
        cfg_path.display()
    );
    Ok(())
}

fn cmd_stores_rm(name: &str) -> Result<()> {
    let cfg_path = stores_config_path();
    let mut file = StoresFile::load(&cfg_path)?.ok_or_else(|| {
        CliError::msg(format!("No store config found at {}.", cfg_path.display()))
    })?;
    if file.stores.remove(name).is_none() {
        return Err(CliError::msg(format!(
            "Store '{name}' not found in {}.",
            cfg_path.display()
        )));
    }
    if file.default.as_deref() == Some(name) {
        file.default = file.stores.keys().next().cloned();
    }
    file.save(&cfg_path)?;
    println!(
        "Removed store '{name}' from {} (files on disk were not modified).",
        cfg_path.display()
    );
    Ok(())
}

fn cmd_stores_default(name: &str) -> Result<()> {
    let cfg_path = stores_config_path();
    let mut file = StoresFile::load(&cfg_path)?.ok_or_else(|| {
        CliError::msg(format!("No store config found at {}.", cfg_path.display()))
    })?;
    if !file.stores.contains_key(name) {
        return Err(CliError::msg(format!(
            "Store '{name}' not found in {}.",
            cfg_path.display()
        )));
    }
    file.default = Some(name.to_string());
    file.save(&cfg_path)?;
    println!("Default store set to '{name}' in {}.", cfg_path.display());
    Ok(())
}
