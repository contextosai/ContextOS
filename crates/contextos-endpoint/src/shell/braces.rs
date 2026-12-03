//! Brace expansion, as the shell does it before anything else: `a{b,c}d` is the two
//! words `abd` and `acd`, and `{1..3}` is `1 2 3`.
//!
//! The lexer writes unquoted `{`, `,` and `}` as the private-use marks below, so a
//! quoted brace is never expanded. Expansion is bounded; a word that would expand
//! past the bound is kept whole and judged as a pattern.

const OPEN: char = '\u{E000}';
const CLOSE: char = '\u{E001}';
const COMMA: char = '\u{E002}';
/// Most words one word expands to.
const LIMIT: usize = 256;
/// Longest word expanded.
const MAX_LEN: usize = 4096;

/// The mark the lexer writes for an unquoted brace character.
pub(super) fn mark(c: char) -> char {
    match c {
        '{' => OPEN,
        '}' => CLOSE,
        _ => COMMA,
    }
}

pub(super) fn has_marks(text: &str) -> bool {
    text.contains([OPEN, CLOSE, COMMA])
}

/// The text with its marks back as the characters they stand for.
pub(super) fn plain(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            OPEN => '{',
            CLOSE => '}',
            COMMA => ',',
            c => c,
        })
        .collect()
}

/// The words `text` expands to, or `None` when there would be too many.
pub(super) fn expand(text: &str) -> Option<Vec<String>> {
    if text.len() > MAX_LEN {
        return None;
    }
    let mut out = Vec::new();
    expand_into(text, &mut out)?;
    Some(out.iter().map(|t| plain(t)).collect())
}

fn expand_into(text: &str, out: &mut Vec<String>) -> Option<()> {
    let chars: Vec<char> = text.chars().collect();
    for (i, _) in chars.iter().enumerate().filter(|(_, c)| **c == OPEN) {
        let mut depth = 0usize;
        let mut commas = Vec::new();
        let mut close = None;
        for (j, &c) in chars.iter().enumerate().skip(i) {
            match c {
                OPEN => depth += 1,
                CLOSE => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(j);
                        break;
                    }
                }
                COMMA if depth == 1 => commas.push(j),
                _ => {}
            }
        }
        let Some(close) = close else { continue };
        let alternatives: Vec<String> = if commas.is_empty() {
            let body: String = chars[i + 1..close].iter().collect();
            match sequence(&body) {
                Sequence::Items(items) => items,
                Sequence::TooMany => return None,
                Sequence::NotOne => continue,
            }
        } else {
            let mut start = i + 1;
            commas
                .iter()
                .chain(std::iter::once(&close))
                .map(|&end| {
                    let part: String = chars[start..end].iter().collect();
                    start = end + 1;
                    part
                })
                .collect()
        };
        let prefix: String = chars[..i].iter().collect();
        let suffix: String = chars[close + 1..].iter().collect();
        for alternative in alternatives {
            expand_into(&format!("{prefix}{alternative}{suffix}"), out)?;
        }
        return Some(());
    }
    out.push(text.to_string());
    (out.len() <= LIMIT).then_some(())
}

enum Sequence {
    NotOne,
    TooMany,
    Items(Vec<String>),
}

/// `1..5`, `5..1`, `0..10..2`, `a..e`: the items of a sequence expression.
fn sequence(body: &str) -> Sequence {
    let parts: Vec<&str> = body.split("..").collect();
    if !(2..=3).contains(&parts.len()) {
        return Sequence::NotOne;
    }
    let step = match parts.get(2).map(|s| s.parse::<i64>()) {
        Some(Ok(s)) => s.unsigned_abs().max(1),
        Some(Err(_)) => return Sequence::NotOne,
        None => 1,
    };
    let numeric = parts[0].parse::<i64>().is_ok() && parts[1].parse::<i64>().is_ok();
    let letters = parts[..2]
        .iter()
        .all(|p| p.len() == 1 && p.chars().all(|c| c.is_ascii_alphabetic()));
    if !(numeric || letters) {
        return Sequence::NotOne;
    }
    items(&parts, step).map_or(Sequence::TooMany, Sequence::Items)
}

fn items(parts: &[&str], step: u64) -> Option<Vec<String>> {
    let range = |a: i64, b: i64| -> Option<Vec<i64>> {
        let count = a.abs_diff(b) / step + 1;
        if count > LIMIT as u64 {
            return None;
        }
        let (count, step) = (i64::try_from(count).ok()?, i64::try_from(step).ok()?);
        let sign = if a <= b { 1 } else { -1 };
        Some((0..count).map(|k| a + sign * k * step).collect())
    };
    if let (Ok(a), Ok(b)) = (parts[0].parse::<i64>(), parts[1].parse::<i64>()) {
        return Some(range(a, b)?.into_iter().map(|v| v.to_string()).collect());
    }
    let single = |s: &str| {
        let mut chars = s.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) if c.is_ascii_alphabetic() => Some(c),
            _ => None,
        }
    };
    let (a, b) = (single(parts[0])?, single(parts[1])?);
    let items = range(i64::from(u32::from(a)), i64::from(u32::from(b)))?;
    Some(
        items
            .into_iter()
            .filter_map(|v| u32::try_from(v).ok().and_then(char::from_u32))
            .map(String::from)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marked(text: &str) -> String {
        text.chars()
            .map(|c| if "{},".contains(c) { mark(c) } else { c })
            .collect()
    }

    #[test]
    fn alternatives_sequences_and_nesting() {
        assert_eq!(
            expand(&marked(".git/hook{s,}/pre-commit")).unwrap(),
            [".git/hooks/pre-commit", ".git/hook/pre-commit"]
        );
        assert_eq!(expand(&marked("{rm,-rf,x}")).unwrap(), ["rm", "-rf", "x"]);
        assert_eq!(expand(&marked("a{1..3}")).unwrap(), ["a1", "a2", "a3"]);
        assert_eq!(expand(&marked("{c..a}")).unwrap(), ["c", "b", "a"]);
        assert_eq!(expand(&marked("{0..6..3}")).unwrap(), ["0", "3", "6"]);
        assert_eq!(expand(&marked("{a,{b,c}}d")).unwrap(), ["ad", "bd", "cd"]);
        // Not expansions: one item, no close, a quoted brace (no marks).
        assert_eq!(expand(&marked("{x}")).unwrap(), ["{x}"]);
        assert_eq!(expand(&marked("{a,b")).unwrap(), ["{a,b"]);
        assert_eq!(expand("{a,b}").unwrap(), ["{a,b}"]);
        assert_eq!(expand(&marked("{foo..bar}")).unwrap(), ["{foo..bar}"]);
        // Too many words: not expanded.
        assert!(expand(&marked("{1..9}{1..9}{1..9}{1..9}")).is_none());
        assert!(expand(&marked("{1..100000}")).is_none());
    }
}
