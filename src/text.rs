/// Text from a peer must not control the terminal or desktop (control and bidi characters).
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' => c,
            '\t' => ' ',
            c if c.is_control() => '\u{fffd}',
            '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}' => '\u{fffd}',
            c => c,
        })
        .collect()
}

/// Nothing of the text can be seen.
pub fn is_blank(s: &str) -> bool {
    use unicode_width::UnicodeWidthChar;
    // Hangul fillers and the empty Braille pattern take a place but show nothing.
    let hidden = ['\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{2800}'];
    s.chars()
        .all(|c| c.is_whitespace() || c.width().unwrap_or(0) == 0 || hidden.contains(&c))
}

/// 1536 -> "1.5 KiB"
pub fn size(bytes: u64) -> String {
    let (mut n, mut unit) = (bytes as f64, "B");
    for u in ["KiB", "MiB", "GiB", "TiB"] {
        // What would be rounded to 1024.0 belongs to the next unit.
        if n < if unit == "B" { 1024.0 } else { 1023.95 } {
            break;
        }
        (n, unit) = (n / 1024.0, u);
    }
    if unit == "B" {
        format!("{bytes} B")
    } else {
        format!("{n:.1} {unit}")
    }
}

/// One safe line for the log: it may contain text chosen by an attacker.
pub fn printable(s: &str) -> String {
    clean(s)
        .replace('\n', "\u{fffd}")
        .chars()
        .take(500)
        .collect()
}

/// Unlike `eprintln!` it does not panic if the log cannot be written, for example on a full disk.
pub fn write_log(s: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{}", printable(s));
}

#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { $crate::text::write_log(&format!($($t)*)) };
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_escape_sequences() {
        assert!(!super::clean("\x1b[2Jx\u{202e}").contains(['\x1b', '\u{202e}']));
    }

    #[test]
    fn log_lines_cannot_be_forged() {
        let s = super::printable("bye\n\x1b]0;title\x07\r\u{85}\u{9b}2J\u{2028}x");
        assert!(
            !s.contains(|c: char| c.is_control() || c == '\u{2028}'),
            "{s:?}"
        );
        assert_eq!(super::printable(&"x".repeat(9999)).len(), 500);
    }

    #[test]
    fn sizes() {
        for (n, s) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (1536, "1.5 KiB"),
            ((1 << 20) - 100, "1023.9 KiB"),
            ((1 << 20) - 1, "1.0 MiB"),
            (1 << 30, "1.0 GiB"),
            (1 << 50, "1024.0 TiB"),
        ] {
            assert_eq!(super::size(n), s);
        }
    }
}
