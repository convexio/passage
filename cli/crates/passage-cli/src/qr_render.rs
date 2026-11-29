use qrcode::{Color, EcLevel, QrCode};

use crate::config::{CliError, Result};

const QUIET_ZONE: usize = 2;
const ANSI_BLACK_ON_WHITE: &str = "\x1b[30;47m";
const ANSI_RESET: &str = "\x1b[0m";

/// Renders `data` as a terminal QR code:
/// - Default: compact UTF-8 half-block (`▀▄█ `) with `\x1b[30;47m` black-on-white contrast
///   and a 2-module quiet zone (fits cleanly in ~23 terminal lines for QR v6).
/// - Fallback (`ascii = true` or `NO_COLOR`): pure ASCII (`##` / `  `) with 2-module quiet zone.
pub fn render_qr(data: &str, ascii: bool) -> Result<String> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L)
        .map_err(|e| CliError::msg(format!("Error: failed to encode QR code: {e}")))?;

    let width = code.width();
    let total = width + QUIET_ZONE * 2;

    let is_dark = |x: usize, y: usize| -> bool {
        if x < QUIET_ZONE || y < QUIET_ZONE {
            return false;
        }
        let mx = x - QUIET_ZONE;
        let my = y - QUIET_ZONE;
        if mx >= width || my >= width {
            return false;
        }
        code[(mx, my)] == Color::Dark
    };

    let mut out = String::new();
    if ascii {
        for y in 0..total {
            for x in 0..total {
                if is_dark(x, y) {
                    out.push_str("##");
                } else {
                    out.push_str("  ");
                }
            }
            out.push('\n');
        }
    } else {
        // Pair rows vertically: top pixel + bottom pixel -> half-block character.
        // With black foreground (30) on white background (47):
        // - top dark, bottom dark   -> '█'
        // - top dark, bottom light  -> '▀'
        // - top light, bottom dark  -> '▄'
        // - top light, bottom light -> ' '
        let mut y = 0;
        while y < total {
            out.push_str(ANSI_BLACK_ON_WHITE);
            for x in 0..total {
                let top = is_dark(x, y);
                let bottom = if y + 1 < total {
                    is_dark(x, y + 1)
                } else {
                    false
                };
                let ch = match (top, bottom) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            out.push_str(ANSI_RESET);
            out.push('\n');
            y += 2;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_half_block_and_ascii_qr() {
        let utf8_qr = render_qr("https://passage.convexio.de/r#test1234", false).unwrap();
        assert!(utf8_qr.contains("\x1b[30;47m"));
        assert!(utf8_qr.contains("\x1b[0m"));
        assert!(utf8_qr.lines().count() >= 10);

        let ascii_qr = render_qr("https://passage.convexio.de/r#test1234", true).unwrap();
        assert!(!ascii_qr.contains("\x1b["));
        assert!(ascii_qr.contains("##"));
        // First two rows must be quiet zone (all spaces)
        let lines: Vec<&str> = ascii_qr.lines().collect();
        assert!(lines[0].chars().all(|c| c == ' '));
        assert!(lines[1].chars().all(|c| c == ' '));
    }
}
