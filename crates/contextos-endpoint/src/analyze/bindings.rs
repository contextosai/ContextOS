//! Names that inline Python code binds only to literal strings: `p = 'a.md'` followed
//! by `open(p, 'w')` writes `a.md`, as `open('a.md', 'w')` does.
//!
//! A name is resolved to every literal it is bound to anywhere in the code, whatever
//! the order or scope, and only when each statement that mentions it is one this
//! module understands. A parameter stands for what every call passes, when the function
//! is only ever called directly. An unpacking, a computed value or anything unclear
//! leaves the name known only at run time.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

/// Names looked up in one piece of code before the rest are left unresolved.
const MAX_NAMES: usize = 32;
/// Values of one name, and mentions of one function, before the name is unresolved.
const MAX_VALUES: usize = 256;

/// The literal bindings of a piece of Python code.
pub(super) struct Bindings<'a> {
    code: &'a str,
    /// The code with string contents and comments blanked, byte for byte; `None` when
    /// it cannot be read reliably.
    masked: Option<String>,
    statements: Vec<Range<usize>>,
    found: BTreeMap<String, Option<Vec<String>>>,
}

impl<'a> Bindings<'a> {
    pub(super) fn new(code: &'a str) -> Self {
        let masked = mask(code).filter(|m| m.is_ascii() && !rebinds_by_name(m));
        let statements = masked.as_deref().and_then(statements);
        Self {
            code,
            masked: masked.filter(|_| statements.is_some()),
            statements: statements.unwrap_or_default(),
            found: BTreeMap::new(),
        }
    }

    /// Every value `name` can have, or `None` when one is known only at run time.
    pub(super) fn values(&mut self, name: &str) -> Option<Vec<String>> {
        if let Some(known) = self.found.get(name) {
            return known.clone();
        }
        if self.found.len() >= MAX_NAMES {
            return None;
        }
        // Until it is read, so a parameter passed on to its own function is unknown.
        self.found.insert(name.to_string(), None);
        let values = self.read(name).and_then(|mut values| {
            values.sort();
            values.dedup();
            (values.len() <= MAX_VALUES).then_some(values)
        });
        self.found.insert(name.to_string(), values.clone());
        values
    }

    fn read(&mut self, name: &str) -> Option<Vec<String>> {
        let masked = self.masked.clone()?;
        let identifier = !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !identifier {
            return None;
        }
        let word = Regex::new(&format!(r"\b{name}\b")).ok()?;
        let assigned = Regex::new(&format!(r#"^\s*{name}\s*=\s*[rRuU]?(?:"( *)"|'( *)')\s*$"#)).ok()?;
        let looped = Regex::new(&format!(r"^\s*for\s+{name}\s+in\s*[\[(]([^\[\]()]*)[\])]\s*:")).ok()?;
        let mut values = Vec::new();
        for range in self.statements.clone() {
            let statement = &masked[range.clone()];
            if !word.is_match(statement) {
                continue;
            }
            if let Some(c) = assigned.captures(statement) {
                let text = c.get(1).or_else(|| c.get(2))?;
                values.push(self.literal(range.start + text.start()..range.start + text.end())?);
            } else if let Some(c) = looped.captures(statement) {
                let (list, whole) = (c.get(1)?, c.get(0)?);
                if may_bind(&statement[whole.end()..], &word) {
                    return None;
                }
                values.extend(self.literals(range.start + list.start()..range.start + list.end())?);
            } else if let Some(header) = Header::read(statement) {
                if may_bind(&statement[header.end..], &word) {
                    return None;
                }
                let position = header.position(statement, name, &word)?;
                values.extend(self.passed(&masked, header.function, name, position)?);
            } else if may_bind(statement, &word) {
                return None;
            }
        }
        (!values.is_empty()).then_some(values)
    }

    /// What the calls of `function` pass as its parameter `name`, at `position`; `None`
    /// when a call passes something unknown or the function is used in another way.
    fn passed(&mut self, masked: &str, function: &str, name: &str, position: usize) -> Option<Vec<String>> {
        let uses = Regex::new(&format!(r"\b{function}\b")).ok()?;
        let keyword = Regex::new(&format!(r"^\s*{name}\s*=")).ok()?;
        let mut values = Vec::new();
        if uses.find_iter(masked).nth(MAX_VALUES).is_some() {
            return None;
        }
        for found in uses.find_iter(masked) {
            let before = masked[..found.start()].trim_end();
            if before.ends_with("def") {
                continue;
            }
            let open = found.end() + masked[found.end()..].find(|c| c != ' ')?;
            if before.ends_with('.') || !masked[open..].starts_with('(') {
                return None;
            }
            let arguments = arguments(masked, open)?.0;
            if arguments
                .iter()
                .any(|a| masked[a.clone()].trim_start().starts_with('*'))
            {
                return None;
            }
            let by_name = arguments
                .iter()
                .find_map(|a| Some(a.start + keyword.find(&masked[a.clone()])?.end()..a.end));
            let argument = by_name.or_else(|| arguments.get(position).cloned())?;
            let text = &masked[argument.clone()];
            match string_item().captures(text) {
                Some(c) => {
                    let inner = c.get(1).or_else(|| c.get(2))?;
                    values.push(self.literal(argument.start + inner.start()..argument.start + inner.end())?);
                }
                None => values.extend(self.values(text.trim())?),
            }
        }
        Some(values)
    }

    /// The text of the literal at `range`; one with an escape is not decoded.
    fn literal(&self, range: Range<usize>) -> Option<String> {
        let text = &self.code[range];
        (!text.is_empty() && !text.contains('\\')).then(|| text.to_string())
    }

    /// The literals of a list that holds nothing else, separated by commas.
    fn literals(&self, range: Range<usize>) -> Option<Vec<String>> {
        let masked = &self.masked.as_deref()?[range.clone()];
        let mut start = range.start;
        let mut out = Vec::new();
        let parts: Vec<&str> = masked.split(',').collect();
        for (i, part) in parts.iter().enumerate() {
            match string_item().captures(part) {
                Some(c) => {
                    let text = c.get(1).or_else(|| c.get(2))?;
                    out.push(self.literal(start + text.start()..start + text.end())?);
                }
                // `('a')` is a string, whose characters the loop would take.
                None if part.trim().is_empty() && i > 0 && i + 1 == parts.len() => {}
                None => return None,
            }
            start += part.len() + 1;
        }
        (parts.len() > 1 || self.code[..range.start].ends_with('[')).then_some(out)
    }
}

/// A function definition's first line.
struct Header<'s> {
    function: &'s str,
    parameters: Vec<Range<usize>>,
    /// Where its parameters end; a body may follow on the same line.
    end: usize,
}

impl<'s> Header<'s> {
    fn read(statement: &'s str) -> Option<Self> {
        static CELL: OnceLock<Regex> = OnceLock::new();
        let pattern = CELL.get_or_init(|| Regex::new(r"^\s*def\s+(\w+)\s*\(").expect("definition pattern"));
        let c = pattern.captures(statement)?;
        let (parameters, end) = arguments(statement, c.get(0)?.end() - 1)?;
        Some(Self {
            function: c.get(1)?.as_str(),
            parameters,
            end,
        })
    }

    /// The position of the plain parameter `name`; `None` when it is absent, has a
    /// default, follows a `*`, or another parameter mentions it.
    fn position(&self, statement: &str, name: &str, word: &Regex) -> Option<usize> {
        let texts: Vec<&str> = self.parameters.iter().map(|p| statement[p.clone()].trim()).collect();
        let at = texts.iter().position(|text| *text == name)?;
        let others = texts.iter().enumerate().filter(|(i, _)| *i != at);
        let plain = others.clone().all(|(_, text)| !word.is_match(text))
            && texts[..at].iter().all(|text| !text.starts_with(['*', '/']));
        plain.then_some(at)
    }
}

/// The comma-separated parts inside the bracket at `open`, and where it closes.
fn arguments(masked: &str, open: usize) -> Option<(Vec<Range<usize>>, usize)> {
    let (mut depth, mut start, mut parts) = (0usize, open + 1, Vec::new());
    for (i, b) in masked.bytes().enumerate().skip(open) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    if !masked[start..i].trim().is_empty() {
                        parts.push(start..i);
                    }
                    return Some((parts, i + 1));
                }
            }
            b',' if depth == 1 => {
                parts.push(start..i);
                start = i + 1;
            }
            _ => {}
        }
    }
    None
}

/// A masked string literal and nothing else.
fn string_item() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r#"^\s*[rRuU]?(?:"( *)"|'( *)')\s*$"#).expect("item pattern"))
}

/// Whether the code can bind a name without naming it as a target.
fn rebinds_by_name(masked: &str) -> bool {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"\b(?:globals|locals|vars|setattr|exec|eval|__\w*dict__|__setattr__)\b|\bimport\s*\(?\s*\*|(?m:^\s*@)",
        )
        .expect("rebinding pattern")
    })
    .is_match(masked)
}

/// Whether `statement` may bind the name `word` matches, erring towards yes.
fn may_bind(statement: &str, word: &Regex) -> bool {
    static CELL: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (declares, alias, each, within) = CELL.get_or_init(|| {
        (
            Regex::new(r"\b(?:def|class|lambda|import|global|nonlocal|del)\b|^\s*case\b").expect("declaration pattern"),
            Regex::new(r"\bas\b").expect("alias pattern"),
            Regex::new(r"\bfor\b").expect("loop pattern"),
            Regex::new(r"\bin\b").expect("membership pattern"),
        )
    });
    let Some(first) = word.find(statement) else {
        return false;
    };
    if declares.is_match(statement) || statement.contains(":=") {
        return true;
    }
    if last_assignment(statement).is_some_and(|at| first.start() < at) {
        return true;
    }
    if alias
        .find(statement)
        .is_some_and(|m| word.is_match(&statement[m.end()..]))
    {
        return true;
    }
    each.find_iter(statement).any(|m| {
        let rest = &statement[m.end()..];
        within.find(rest).is_none_or(|end| word.is_match(&rest[..end.start()]))
    })
}

/// Where the last `=` outside brackets that assigns (`=`, `+=`) stands.
fn last_assignment(statement: &str) -> Option<usize> {
    let bytes = statement.as_bytes();
    let (mut depth, mut last) = (0usize, None);
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 => {
                let before = i.checked_sub(1).map(|j| bytes[j]);
                let compares = bytes.get(i + 1) == Some(&b'=') || matches!(before, Some(b'=' | b'!' | b'<' | b'>'));
                if !compares {
                    last = Some(i);
                }
            }
            _ => {}
        }
    }
    last
}

/// The statements of masked code; `None` when its brackets do not match.
fn statements(masked: &str) -> Option<Vec<Range<usize>>> {
    let (mut depth, mut start, mut out) = (0usize, 0, Vec::new());
    for (i, b) in masked.bytes().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.checked_sub(1)?,
            b'\n' | b'\r' | b';' if depth == 0 => {
                out.push(start..i);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(start..masked.len());
    (depth == 0).then_some(out)
}

/// `code` with the contents of its strings, its comments and its line continuations
/// replaced by as many spaces; `None` for a string that does not end, or a formatted
/// one that may bind a name or that nests quotes.
fn mask(code: &str) -> Option<String> {
    let bytes = code.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                    out[i] = b' ';
                    i += 1;
                }
            }
            b'\\' => {
                let end = match (bytes.get(i + 1), bytes.get(i + 2)) {
                    (Some(b'\r'), Some(b'\n')) => i + 3,
                    (Some(b'\r' | b'\n'), _) => i + 2,
                    _ => return None,
                };
                out[i..end].fill(b' ');
                i = end;
            }
            quote @ (b'"' | b'\'') => {
                let prefix = bytes[..i].iter().rev().take_while(|b| b.is_ascii_alphabetic());
                let formatted = prefix.take(3).any(|b| matches!(b, b'f' | b'F' | b't' | b'T'));
                let width = if bytes[i..].starts_with(&[quote; 3]) { 3 } else { 1 };
                let start = i + width;
                let mut end = start;
                while !bytes.get(end..)?.starts_with(&[quote; 3][..width]) {
                    match bytes.get(end)? {
                        b'\\' => end += 2,
                        b'\n' | b'\r' if width == 1 => return None,
                        _ => end += 1,
                    }
                }
                let text = &code[start..end];
                if formatted && (text.contains(":=") || text.matches('{').count() != text.matches('}').count()) {
                    return None;
                }
                out[start..end].fill(b' ');
                i = end + width;
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::Bindings;

    fn values(code: &str) -> Option<Vec<String>> {
        Bindings::new(code).values("p")
    }

    #[test]
    fn a_name_bound_only_to_literals_is_known() {
        for (code, expected) in [
            ("p='a.md'; s=open(p).read(); open(p,'w').write(s)", &["a.md"][..]),
            (
                "import re\np = \"a.md\"  # the guide\ns = open(p).read()\nassert s.count('x') == 1, p\n",
                &["a.md"],
            ),
            ("p='a'\nopen(p,'w')\np='b'\nopen(p,'w')", &["a", "b"]),
            (
                "def f():\n    p = 'a'\n    with open(p, 'w') as f: f.write('x')",
                &["a"],
            ),
            ("for p in ['a', 'b',]:\n    open(p, 'w')", &["a", "b"]),
            ("for p in ('a',): open(p, 'w')", &["a"]),
            ("p='a'\ns='''\np = other()\n'''\nopen(p,'w').write(s)", &["a"]),
            ("p='a'\nprint(f'{p} done', [x for x in s if x != p])", &["a"]),
            (
                "def f(p, a):\n    s = open(p).read()\n    open(p,'w').write(s)\nf('a', x)\nf('b', '''p = 1''')",
                &["a", "b"],
            ),
            ("e='a'\ndef f(q, p): open(p,'w')\nf(x, e); f(y, p='b')", &["a", "b"]),
            (
                "def f(p):\n    open(p,'w')\nfor q in ['a', 'b']:\n    f(q)",
                &["a", "b"],
            ),
            ("p='a'\ndef f(p): open(p,'w')\nf('b')", &["a", "b"]),
            ("p='é.md'\nopen(p,'w')", &["é.md"]),
        ] {
            assert_eq!(
                values(code).as_deref(),
                Some(expected.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()).as_deref(),
                "{code}"
            );
        }
    }

    #[test]
    fn work_is_bounded_on_crafted_code() {
        let nested = format!(
            "def f(p): open(p,'w')\n{}'a'{}",
            "f(".repeat(20_000),
            ")".repeat(20_000)
        );
        assert_eq!(values(&nested), None);
        let link = |i: usize| format!("def f{i}(p{i}): {}\n", format!("f{}(p{i});", i + 1).repeat(200));
        let mut chain: String = (0..30).map(link).collect();
        chain.push_str("def f30(p): open(p,'w')\nf0('a')");
        assert_eq!(values(&chain), Some(vec!["a".to_string()]));
    }

    #[test]
    fn a_name_that_may_hold_another_value_is_not() {
        for code in [
            "open(p, 'w')",
            "import sys\np = sys.argv[1]\nopen(p,'w')",
            "p='a'\np = input()",
            "p='a'\np += '/../../b'",
            "p='a' + x",
            "p='a' 'b'",
            "p='a'.replace('a', x)",
            "p=f'{x}/a'",
            "p='\\x2fetc/passwd'",
            "p='''a'''",
            "p='a'; q = p = x",
            "p='a'; p, q = x, y",
            "p='a'; (p) = x",
            "p='a'; [p] = x",
            "p='a'; p: str = x",
            "p='a'\nif (p := x): pass",
            "p='a'\nprint(f'{(p := x)}')",
            "p='a'\nif x: p = y",
            "p='a'\nfor p in x: pass",
            "p='a'\nfor q, p in x: pass",
            "p='a'\nfor \\\n p in x: pass",
            "p='a'\n[0 for p in x]",
            "for p in ('ab'): pass",
            "for p in ['a', x]: pass",
            "for p in ['a']: p = x",
            "for p in ['a'] + x: pass",
            "p='a'\nwith x as p: pass",
            "p='a'\nwith x as (q, p): pass",
            "p='a'\nimport x as p",
            "p='a'\nfrom x import p",
            "p='a'\nfrom x import *",
            "def f(p): open(p,'w')",
            "def f(p): open(p,'w')\nf('a'); f(x)",
            "def f(p): open(p,'w')\nf('a' + x)",
            "def f(p): open(p,'w')\nf('a'); f(*x)",
            "def f(p): open(p,'w')\nf('a'); f(**x)",
            "def f(p): open(p,'w')\nf('a'); map(f, x)",
            "def f(p): open(p,'w')\nf('a'); g = f\ng(x)",
            "def f(p): open(p,'w')\nf('a'); m.f(x)",
            "def f(p): open(p,'w')\nf\\\n(x)",
            "def f(p): open(p,'w')\nf('a')\nh(f\n(x))",
            "def f(p): p = x; open(p,'w')\nf('a')",
            "def f(p):\n    p = p + x\n    open(p,'w')\nf('a')",
            "def f(p):\n    f(p)\nf('a')",
            "def f(p=x): open(p,'w')\nf('a')",
            "def f(q, p): open(p,'w')\nf('a')",
            "def f(*q, p): open(p,'w')\nf('a', p='b')",
            "@d\ndef f(p): open(p,'w')\nf('a')",
            "async def f(p): open(p,'w')\nf('a')",
            "class C:\n  def f(self, p): open(p,'w')\nC().f('a')",
            "p='a'\nf = lambda p: open(p,'w')",
            "p='a'\nglobals()['p'] = x",
            "p='a'\nexec(x)",
            "p='a'\nmatch x:\n  case p: pass",
            "p='a'\n\u{ff50} = x",
            "p='a' # note\rp = x",
            "p='a'\nq = \"unfinished\np = x",
            "p='a'\nf(",
        ] {
            assert_eq!(values(code), None, "{code}");
        }
    }
}
