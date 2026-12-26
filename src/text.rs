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

/// The characters with the columns they take on the screen. Several can form one sign, such as an
/// emoji with its variant; its whole width is given to the first one.
pub fn widths(s: &str) -> impl Iterator<Item = (char, usize)> {
    use unicode_segmentation::UnicodeSegmentation;
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    // In ordinary Latin text every character stands alone, and looking for signs is slow.
    let simple = s.chars().all(|c| c < '\u{300}');
    let alone = |c: char| (c, c.width().unwrap_or(0));
    let (latin, other) = if simple { (s, "") } else { ("", s) };
    let signs = other.graphemes(true).flat_map(|g| {
        let width = if g.contains(char::is_control) {
            0
        } else {
            g.width()
        };
        let one = move |(i, c)| (c, if i == 0 { width } else { 0 });
        g.chars().enumerate().map(one)
    });
    latin.chars().map(alone).chain(signs)
}

/// Letters without their case and accents, each with the number of its character in the text.
fn plain(s: &str) -> impl Iterator<Item = (usize, char)> {
    use unicode_normalization::UnicodeNormalization;
    use unicode_normalization::char::is_combining_mark;
    s.chars().enumerate().flat_map(|(i, c)| {
        let parts = std::iter::once(c).nfd().filter(|c| !is_combining_mark(*c));
        parts.flat_map(char::to_lowercase).map(move |c| (i, c))
    })
}

/// What to look for: words in any order, without their case and accents.
pub fn search_words(query: &str) -> Vec<String> {
    let words = query.split_whitespace();
    let words = words.map(|w| plain(w).map(|(_, c)| c).collect::<String>());
    words.filter(|w| !w.is_empty()).collect()
}

/// If the text contains all the words: where the first one is, in characters.
pub fn find_words(text: &str, words: &[String]) -> Option<std::ops::Range<usize>> {
    let all: String = match text.is_ascii() {
        true => text.to_ascii_lowercase(),
        false => plain(text).map(|(_, c)| c).collect(),
    };
    if !words.iter().all(|w| all.contains(w.as_str())) {
        return None;
    }
    let word = words.first()?;
    let start = all[..all.find(word.as_str())?].chars().count();
    let mut at = plain(text).map(|(i, _)| i).skip(start);
    let from = at.next()?;
    let last = at.take(word.chars().count() - 1).last().unwrap_or(from);
    // With the accents written after the last letter.
    let accents = text.chars().skip(last + 1);
    let accents = accents.take_while(|c| plain(c.encode_utf8(&mut [0; 4])).next().is_none());
    Some(from..last + 1 + accents.count())
}

/// Columns of a text on the screen.
pub fn width(s: &str) -> usize {
    widths(s).map(|(_, w)| w).sum()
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
    fn finding_words() {
        use super::{find_words, search_words};
        let find = |text: &str, query: &str| {
            let at = find_words(text, &search_words(query))?;
            Some(
                text.chars()
                    .skip(at.start)
                    .take(at.len())
                    .collect::<String>(),
            )
        };
        for (text, query, found) in [
            ("Hello World", "world", Some("World")),
            ("\u{10e}akujem za list", "dakujem", Some("\u{10e}akujem")),
            ("dakujem", "\u{10f}AKUJEM", Some("dakujem")),
            ("za\u{17e}lt\u{fd} k\u{f4}\u{148}", "kon zx", None),
            ("za\u{17e}lt\u{fd} k\u{f4}\u{148}", "kon zal", None),
            (
                "za\u{17e}lt\u{fd} k\u{f4}\u{148}",
                " kon  zaz ",
                Some("k\u{f4}\u{148}"),
            ),
            ("a cafe\u{301}!", "CAF\u{c9}", Some("cafe\u{301}")),
            ("\u{4e2d}\u{6587}", "\u{6587}", Some("\u{6587}")),
            ("abc", "abcd", None),
            ("abc", "", None),
            ("", "a", None),
        ] {
            assert_eq!(find(text, query).as_deref(), found, "{query} in {text}");
        }
        assert!(search_words(" \u{301} ").is_empty(), "nothing to look for");
    }

    /// The quick way for Latin text must not differ from the other one.
    #[test]
    fn widths_of_signs() {
        use super::{width, widths};
        for c in (0..0x300).filter_map(char::from_u32) {
            let (alone, with) = (c.to_string(), format!("{c}\u{4e2d}"));
            assert_eq!(width(&alone) + 2, width(&with), "{c:?}");
        }
        for (s, w) in [
            ("", 0),
            ("\u{10d}a\n", 2),
            ("\u{4e2d}", 2),
            ("e\u{301}", 1),
            ("\u{2764}", 1),
            ("\u{2764}\u{fe0f}", 2),
            ("\u{1f468}\u{200d}\u{1f469}", 2),
            ("\u{1f1f8}\u{1f1f0}", 2),
        ] {
            assert_eq!(width(s), w, "{s:?}");
            assert_eq!(widths(s).map(|(c, _)| c).collect::<String>(), s);
        }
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
