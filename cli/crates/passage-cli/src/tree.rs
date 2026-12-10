use std::fs;
use std::io::{self, Write};
use std::path::Path;

use crate::config::Result;

const ANSI_BLUE_BOLD: &str = "\x1b[1;34m";
const ANSI_RESET: &str = "\x1b[0m";

#[derive(Debug)]
struct Node {
    name: String,
    is_dir: bool,
    children: Vec<Node>,
}

/// Prints a native colored directory tree (matching `tree -N -C -l --noreport` with `.age` stripped).
pub fn print_tree<W: Write>(
    out: &mut W,
    root_dir: &Path,
    header: &str,
    filter_terms: Option<&[String]>,
    color: bool,
) -> Result<()> {
    writeln!(out, "{header}")?;
    let terms_lower: Option<Vec<String>> =
        filter_terms.map(|ts| ts.iter().map(|t| t.to_lowercase()).collect());
    let children = build_children(root_dir, terms_lower.as_deref(), false)?;
    render_nodes(out, &children, "", color)?;
    Ok(())
}

fn build_children(
    dir: &Path,
    filter_terms: Option<&[String]>,
    ancestor_matched: bool,
) -> io::Result<Vec<Node>> {
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            !s.starts_with('.')
        })
        .collect();

    entries.sort_by(|a, b| {
        a.file_name()
            .to_string_lossy()
            .to_lowercase()
            .cmp(&b.file_name().to_string_lossy().to_lowercase())
            .then_with(|| a.file_name().cmp(&b.file_name()))
    });

    let mut nodes = Vec::new();
    for entry in entries {
        let path = entry.path();
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let raw_name = entry.file_name().to_string_lossy().to_string();

        if meta.is_dir() {
            let dir_matches = ancestor_matched || matches_terms(&raw_name, filter_terms);
            let sub_children = build_children(&path, filter_terms, dir_matches)?;
            if filter_terms.is_none() || dir_matches || !sub_children.is_empty() {
                nodes.push(Node {
                    name: raw_name,
                    is_dir: true,
                    children: sub_children,
                });
            }
        } else if raw_name.ends_with(".age") {
            let display = raw_name
                .strip_suffix(".age")
                .unwrap_or(&raw_name)
                .to_string();
            if ancestor_matched || matches_terms(&display, filter_terms) {
                nodes.push(Node {
                    name: display,
                    is_dir: false,
                    children: Vec::new(),
                });
            }
        }
    }
    Ok(nodes)
}

fn matches_terms(name: &str, terms: Option<&[String]>) -> bool {
    let Some(terms) = terms else {
        return true;
    };
    let lower = name.to_lowercase();
    terms.iter().any(|t| lower.contains(t.as_str()))
}

fn render_nodes<W: Write>(
    out: &mut W,
    nodes: &[Node],
    prefix: &str,
    color: bool,
) -> io::Result<()> {
    let len = nodes.len();
    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx + 1 == len;
        let connector = if is_last { "└── " } else { "├── " };
        if node.is_dir && color {
            writeln!(
                out,
                "{prefix}{connector}{ANSI_BLUE_BOLD}{}{ANSI_RESET}",
                node.name
            )?;
        } else {
            writeln!(out, "{prefix}{connector}{}", node.name)?;
        }
        if !node.children.is_empty() {
            let next_prefix = format!("{prefix}{}", if is_last { "    " } else { "│   " });
            render_nodes(out, &node.children, &next_prefix, color)?;
        }
    }
    Ok(())
}
