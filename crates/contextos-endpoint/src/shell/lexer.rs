//! The lexer: characters to words, operators and redirections.

use std::fmt::Write as _;

use super::braces;
use super::{RedirOp, Word};

#[derive(Debug)]
pub(super) enum Token {
    Word(Word, Vec<String>),
    Pipe,
    Sep,
    Redir(Option<u32>, RedirOp),
    Newline,
}

pub(super) struct Lexer {
    chars: Vec<char>,
    pos: usize,
    pub(super) errors: Vec<String>,
}

impl Lexer {
    pub(super) fn new(source: &str) -> Self {
        Self {
            chars: source.chars().collect(),
            pos: 0,
            errors: Vec::new(),
        }
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    pub(super) fn tokens(&mut self) -> Vec<Token> {
        let mut out = Vec::new();
        // Here-document delimiters waiting for the next newline.
        let mut pending: Vec<(String, bool)> = Vec::new();
        let mut bodies: Vec<String> = Vec::new();
        while let Some(c) = self.peek(0) {
            match c {
                ' ' | '\t' => self.pos += 1,
                '\\' if self.peek(1) == Some('\n') => self.pos += 2,
                '\n' => {
                    self.pos += 1;
                    for (delimiter, strip) in std::mem::take(&mut pending) {
                        bodies.push(self.heredoc_body(&delimiter, strip));
                    }
                    out.push(Token::Newline);
                }
                '#' => {
                    while self.peek(0).is_some_and(|c| c != '\n') {
                        self.pos += 1;
                    }
                }
                '|' => {
                    self.pos += 1;
                    if self.peek(0) == Some('|') {
                        self.pos += 1;
                        out.push(Token::Sep);
                    } else {
                        if self.peek(0) == Some('&') {
                            self.pos += 1;
                        }
                        out.push(Token::Pipe);
                    }
                }
                '&' if self.peek(1) == Some('>') => {
                    self.pos += 2;
                    let op = if self.peek(0) == Some('>') {
                        self.pos += 1;
                        RedirOp::Append
                    } else {
                        RedirOp::Out
                    };
                    out.push(Token::Redir(None, op));
                }
                '&' | ';' | '(' | ')' => {
                    self.pos += 1;
                    while matches!(self.peek(0), Some('&' | ';')) {
                        self.pos += 1;
                    }
                    out.push(Token::Sep);
                }
                '<' | '>' if self.peek(1) != Some('(') => {
                    let (op, strip) = self.redirect_op();
                    if op == RedirOp::HereDoc {
                        self.skip_blanks();
                        let (word, _) = self.word();
                        pending.push((braces::plain(&word.text), strip));
                        out.push(Token::Redir(None, op));
                        out.push(Token::Word(word, Vec::new()));
                    } else {
                        out.push(Token::Redir(None, op));
                    }
                }
                d if d.is_ascii_digit() && self.digit_redirect() => {
                    let mut fd = 0u32;
                    while let Some(d) = self.peek(0).and_then(|c| c.to_digit(10)) {
                        fd = fd.saturating_mul(10).saturating_add(d);
                        self.pos += 1;
                    }
                    let (op, _) = self.redirect_op();
                    out.push(Token::Redir(Some(fd), op));
                }
                _ => {
                    let (word, subs) = self.word();
                    out.push(Token::Word(word, subs));
                }
            }
        }
        for (delimiter, _) in pending {
            self.errors.push(format!("here-document `{delimiter}` has no body"));
        }
        attach_bodies(&mut out, bodies);
        out
    }

    fn skip_blanks(&mut self) {
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.pos += 1;
        }
    }

    /// Digits followed directly by `<` or `>`.
    fn digit_redirect(&self) -> bool {
        let mut i = 0;
        while self.peek(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        matches!(self.peek(i), Some('<' | '>')) && self.peek(i + 1) != Some('(')
    }

    fn redirect_op(&mut self) -> (RedirOp, bool) {
        let c = self.peek(0).unwrap_or('>');
        self.pos += 1;
        if c == '<' {
            match (self.peek(0), self.peek(1)) {
                (Some('<'), Some('<')) => {
                    self.pos += 2;
                    (RedirOp::HereString, false)
                }
                (Some('<'), Some('-')) => {
                    self.pos += 2;
                    (RedirOp::HereDoc, true)
                }
                (Some('<'), _) => {
                    self.pos += 1;
                    (RedirOp::HereDoc, false)
                }
                (Some('&'), _) => {
                    self.pos += 1;
                    (RedirOp::Dup, false)
                }
                (Some('>'), _) => {
                    self.pos += 1;
                    (RedirOp::In, false)
                }
                _ => (RedirOp::In, false),
            }
        } else {
            match self.peek(0) {
                Some('>') => {
                    self.pos += 1;
                    (RedirOp::Append, false)
                }
                Some('&') => {
                    self.pos += 1;
                    (RedirOp::Dup, false)
                }
                Some('|') => {
                    self.pos += 1;
                    (RedirOp::Out, false)
                }
                _ => (RedirOp::Out, false),
            }
        }
    }

    fn heredoc_body(&mut self, delimiter: &str, strip: bool) -> String {
        let mut body = String::new();
        loop {
            if self.peek(0).is_none() {
                self.errors
                    .push(format!("here-document `{delimiter}` is not terminated"));
                return body;
            }
            let start = self.pos;
            while self.peek(0).is_some_and(|c| c != '\n') {
                self.pos += 1;
            }
            let line: String = self.chars[start..self.pos].iter().collect();
            if self.peek(0) == Some('\n') {
                self.pos += 1;
            }
            let compare = if strip { line.trim_start_matches('\t') } else { &line };
            if compare == delimiter {
                return body;
            }
            body.push_str(&line);
            body.push('\n');
        }
    }

    /// One word and the source text of the substitutions in it.
    fn word(&mut self) -> (Word, Vec<String>) {
        let mut word = Word::default();
        let mut subs = Vec::new();
        let start = self.pos;
        while let Some(c) = self.peek(0) {
            match c {
                ' ' | '\t' | '\n' | ';' | '&' | '|' | ')' => break,
                '(' if self.pos == start => break,
                '<' | '>' if self.peek(1) == Some('(') => {
                    self.pos += 1;
                    let text = self.balanced('(', ')');
                    let _ = write!(word.text, "<({text})");
                    word.dynamic = true;
                    subs.push(text);
                }
                '<' | '>' => break,
                // A line continuation joins the word's halves, as the shell does.
                '\\' if self.peek(1) == Some('\n') => self.pos += 2,
                '\\' => {
                    self.pos += 1;
                    if let Some(next) = self.peek(0) {
                        word.text.push(next);
                        word.quoted = true;
                        self.pos += 1;
                    }
                }
                '\'' => {
                    self.pos += 1;
                    word.quoted = true;
                    while let Some(c) = self.peek(0) {
                        self.pos += 1;
                        if c == '\'' {
                            break;
                        }
                        word.text.push(c);
                    }
                    if self.chars.get(self.pos - 1) != Some(&'\'') {
                        self.errors.push("unterminated single quote".into());
                    }
                }
                '"' => {
                    self.pos += 1;
                    word.quoted = true;
                    self.double_quoted(&mut word, &mut subs);
                }
                '$' => self.dollar(&mut word, &mut subs),
                '`' => {
                    self.pos += 1;
                    let text = self.until_backtick();
                    let _ = write!(word.text, "`{text}`");
                    word.dynamic = true;
                    subs.push(text);
                }
                '*' | '?' | '[' => {
                    word.glob = true;
                    word.text.push(c);
                    self.pos += 1;
                }
                '{' | '}' | ',' => {
                    word.text.push(braces::mark(c));
                    self.pos += 1;
                }
                _ => {
                    word.text.push(c);
                    self.pos += 1;
                }
            }
        }
        if self.pos == start {
            // A stray `(` at word start: consume it so the lexer advances.
            self.pos += 1;
        }
        (word, subs)
    }

    fn double_quoted(&mut self, word: &mut Word, subs: &mut Vec<String>) {
        while let Some(c) = self.peek(0) {
            match c {
                '"' => {
                    self.pos += 1;
                    return;
                }
                '\\' => {
                    self.pos += 1;
                    if let Some(next) = self.peek(0) {
                        if !matches!(next, '$' | '`' | '"' | '\\' | '\n') {
                            word.text.push('\\');
                        }
                        if next != '\n' {
                            word.text.push(next);
                        }
                        self.pos += 1;
                    }
                }
                '$' => self.dollar(word, subs),
                '`' => {
                    self.pos += 1;
                    let text = self.until_backtick();
                    let _ = write!(word.text, "`{text}`");
                    word.dynamic = true;
                    subs.push(text);
                }
                _ => {
                    word.text.push(c);
                    self.pos += 1;
                }
            }
        }
        self.errors.push("unterminated double quote".into());
    }

    fn dollar(&mut self, word: &mut Word, subs: &mut Vec<String>) {
        match self.peek(1) {
            Some('(') if self.peek(2) == Some('(') => {
                self.pos += 1;
                let text = self.balanced('(', ')');
                let _ = write!(word.text, "$({text})");
                word.dynamic = true;
                // Arithmetic runs the substitutions inside it.
                subs.extend(nested_subs(&text));
            }
            Some('(') => {
                self.pos += 1;
                let text = self.balanced('(', ')');
                let _ = write!(word.text, "$({text})");
                word.dynamic = true;
                subs.push(text);
            }
            Some('{') => {
                self.pos += 1;
                let text = self.balanced('{', '}');
                let _ = write!(word.text, "${{{text}}}");
                word.dynamic = true;
                // `${x:-$(cmd)}` runs `cmd`.
                subs.extend(nested_subs(&text));
            }
            Some('\'') => {
                self.pos += 2;
                word.quoted = true;
                while let Some(c) = self.peek(0) {
                    self.pos += 1;
                    match c {
                        '\'' => return,
                        '\\' => {
                            let next = self.peek(0).unwrap_or('\\');
                            self.pos += 1;
                            word.text.push(match next {
                                'n' => '\n',
                                't' => '\t',
                                other => other,
                            });
                        }
                        other => word.text.push(other),
                    }
                }
                self.errors.push("unterminated $'…' quote".into());
            }
            Some(c) if c.is_ascii_alphanumeric() || matches!(c, '_' | '?' | '$' | '!' | '#' | '@' | '*' | '-') => {
                self.pos += 1;
                word.text.push('$');
                if c.is_ascii_alphabetic() || c == '_' {
                    while self.peek(0).is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                        word.text.push(self.peek(0).unwrap_or('_'));
                        self.pos += 1;
                    }
                } else {
                    word.text.push(c);
                    self.pos += 1;
                }
                word.dynamic = true;
            }
            _ => {
                word.text.push('$');
                self.pos += 1;
            }
        }
    }

    /// The text between `open` (at the cursor) and its matching `close`, skipping
    /// quoted text; the cursor ends after `close`.
    fn balanced(&mut self, open: char, close: char) -> String {
        self.pos += 1;
        let start = self.pos;
        let mut depth = 1usize;
        while let Some(c) = self.peek(0) {
            match c {
                '\\' => self.pos += 1,
                '\'' => {
                    self.pos += 1;
                    while self.peek(0).is_some_and(|c| c != '\'') {
                        self.pos += 1;
                    }
                }
                '"' => {
                    self.pos += 1;
                    while self.peek(0).is_some_and(|c| c != '"') {
                        if self.peek(0) == Some('\\') {
                            self.pos += 1;
                        }
                        self.pos += 1;
                    }
                }
                c if c == open => depth += 1,
                c if c == close => {
                    depth -= 1;
                    if depth == 0 {
                        let text: String = self.chars[start..self.pos].iter().collect();
                        self.pos += 1;
                        return text;
                    }
                }
                _ => {}
            }
            self.pos += 1;
        }
        self.errors.push(format!("unterminated `{open}`"));
        self.chars[start.min(self.chars.len())..].iter().collect()
    }

    fn until_backtick(&mut self) -> String {
        let mut text = String::new();
        while let Some(c) = self.peek(0) {
            self.pos += 1;
            match c {
                '`' => return text,
                '\\' => {
                    if let Some(next) = self.peek(0) {
                        text.push(next);
                        self.pos += 1;
                    }
                }
                other => text.push(other),
            }
        }
        self.errors.push("unterminated backquote".into());
        text
    }
}

/// The scripts of the command and process substitutions inside the text of an
/// arithmetic or parameter expansion, at any depth. Quoting is not honoured, so a
/// quoted `$(…)` is read too: reading more is the safe side for analysis.
pub(super) fn nested_subs(text: &str) -> Vec<String> {
    let mut lexer = Lexer::new(text);
    let mut out = Vec::new();
    while let Some(c) = lexer.peek(0) {
        match (c, lexer.peek(1), lexer.peek(2)) {
            ('\\', _, _) => lexer.pos += 2,
            ('`', _, _) => {
                lexer.pos += 1;
                out.push(lexer.until_backtick());
            }
            ('$', Some('('), Some('(')) => {
                lexer.pos += 1;
                out.extend(nested_subs(&lexer.balanced('(', ')')));
            }
            ('$' | '<' | '>', Some('('), _) => {
                lexer.pos += 1;
                out.push(lexer.balanced('(', ')'));
            }
            ('$', Some('{'), _) => {
                lexer.pos += 1;
                out.extend(nested_subs(&lexer.balanced('{', '}')));
            }
            _ => lexer.pos += 1,
        }
    }
    out
}

/// Gives each here-document's body to the command it feeds: the word after a
/// here-document redirect is its delimiter, replaced by the body as a literal.
pub(super) fn attach_bodies(tokens: &mut [Token], bodies: Vec<String>) {
    let mut bodies = bodies.into_iter();
    let mut i = 0;
    while i + 1 < tokens.len() {
        if matches!(tokens[i], Token::Redir(_, RedirOp::HereDoc)) {
            let body = bodies.next().unwrap_or_default();
            tokens[i + 1] = Token::Word(Word::literal(&body), Vec::new());
        }
        i += 1;
    }
}
