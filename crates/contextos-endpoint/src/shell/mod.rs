//! A POSIX shell reader for analysis, not execution.
//!
//! It splits a command line into pipelines of simple commands, with their environment
//! assignments, redirections, here-document bodies and the scripts nested in command
//! and process substitutions. Brace expansion, which needs no run-time value, is done
//! as the shell does it; nothing else is expanded: a word that depends on a
//! variable, a substitution or arithmetic is marked `dynamic`, and an unquoted glob is
//! marked `glob`, so the analyzers can say what they could not resolve instead of
//! guessing. Compound commands (`if`, `for`, `while`, groups and subshells) are
//! flattened into their simple commands, which is what the analysis needs: every
//! command that may run.

mod braces;
mod lexer;

use lexer::{Lexer, Token};

/// Deepest nesting of substitutions read; deeper text is reported unparsed.
const MAX_DEPTH: usize = 8;
/// Longest command line read.
pub const MAX_INPUT: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Word {
    /// The text with quotes removed; dynamic parts keep their source text.
    pub text: String,
    /// Part of the word is only known at run time.
    pub dynamic: bool,
    /// Contains an unquoted `*`, `?` or `[`.
    pub glob: bool,
    /// Some part of the word was quoted.
    pub quoted: bool,
}

impl Word {
    fn literal(text: &str) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirOp {
    /// `>`, `>|`, `&>`
    Out,
    /// `>>`, `&>>`
    Append,
    /// `<`
    In,
    /// `<>`: opened for reading and writing
    ReadWrite,
    /// `<<<`
    HereString,
    /// `<<`, `<<-`
    HereDoc,
    /// `>&N`, `<&N`
    Dup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub fd: Option<u32>,
    pub op: RedirOp,
    pub target: Word,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Simple {
    pub env: Vec<(String, Word)>,
    pub argv: Vec<Word>,
    pub redirects: Vec<Redirect>,
    /// The body of a here-document feeding this command.
    pub heredoc: Option<String>,
    /// Scripts in command and process substitutions in this command's words.
    pub nested: Vec<Script>,
}

impl Simple {
    /// The program name without its directory.
    #[must_use]
    pub fn program(&self) -> Option<&str> {
        self.argv.first().map(|w| w.text.rsplit('/').next().unwrap_or(&w.text))
    }

    fn is_empty(&self) -> bool {
        self.env.is_empty() && self.argv.is_empty() && self.redirects.is_empty() && self.nested.is_empty()
    }
}

/// Commands joined by `|`: each one's output feeds the next.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pipeline {
    pub commands: Vec<Simple>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Script {
    pub pipelines: Vec<Pipeline>,
    /// Why some of the text could not be read.
    pub unparsed: Vec<String>,
}

impl Script {
    /// Every simple command, nested substitutions included, outermost first.
    #[must_use]
    pub fn all_commands(&self) -> Vec<&Simple> {
        let mut out = Vec::new();
        for pipeline in &self.pipelines {
            for command in &pipeline.commands {
                out.push(command);
                for nested in &command.nested {
                    out.extend(nested.all_commands());
                }
            }
        }
        out
    }

    /// Every reason text went unread, nested substitutions included.
    #[must_use]
    pub fn all_unparsed(&self) -> Vec<String> {
        let mut out = self.unparsed.clone();
        for command in self.all_commands() {
            for nested in &command.nested {
                out.extend(nested.unparsed.iter().cloned());
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Reads `source`.
#[must_use]
pub fn parse(source: &str) -> Script {
    parse_at(source, 0)
}

/// The scripts a dynamic word's text substitutes (`$(…)`, backquotes, `<(…)`).
#[must_use]
pub fn substitutions(text: &str) -> Vec<Script> {
    lexer::nested_subs(text).iter().map(|s| parse(s)).collect()
}

fn parse_at(source: &str, depth: usize) -> Script {
    let mut script = Script::default();
    if depth > MAX_DEPTH {
        script.unparsed.push("substitutions nested too deeply".into());
        return script;
    }
    if source.len() > MAX_INPUT {
        script.unparsed.push(format!("command longer than {MAX_INPUT} bytes"));
        return script;
    }
    let mut lexer = Lexer::new(source);
    let tokens = lexer.tokens();
    script.unparsed.append(&mut lexer.errors);
    build(tokens, depth, &mut script);
    script
}

const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "function",
];

fn build(tokens: Vec<Token>, depth: usize, script: &mut Script) {
    let mut pipeline = Pipeline::default();
    let mut current = Simple::default();
    let mut pending_redirect: Option<(Option<u32>, RedirOp)> = None;
    let flush = |current: &mut Simple, pipeline: &mut Pipeline| {
        let done = std::mem::take(current);
        if !done.is_empty() {
            pipeline.commands.push(done);
        }
    };
    for token in tokens {
        match token {
            Token::Word(word, substitutions) => {
                for text in substitutions {
                    current.nested.push(parse_at(&text, depth + 1));
                }
                let plain = Word {
                    text: braces::plain(&word.text),
                    ..word.clone()
                };
                if let Some((fd, op)) = pending_redirect.take() {
                    if op == RedirOp::HereDoc {
                        current.heredoc = Some(plain.text.clone());
                        current.redirects.push(Redirect { fd, op, target: plain });
                    } else {
                        // A target that expands to several words is an error in the
                        // shell; each is recorded, so none is missed.
                        for target in expand_word(word) {
                            current.redirects.push(Redirect { fd, op, target });
                        }
                    }
                    continue;
                }
                if current.argv.is_empty() {
                    // Assignments are not brace-expanded.
                    if let Some((name, value)) = assignment(&plain) {
                        current.env.push((name, value));
                        continue;
                    }
                    if !plain.quoted && KEYWORDS.contains(&plain.text.as_str()) {
                        continue;
                    }
                }
                current.argv.extend(expand_word(word));
            }
            Token::Redir(fd, op) => pending_redirect = Some((fd, op)),
            Token::Pipe => flush(&mut current, &mut pipeline),
            Token::Sep | Token::Newline => {
                flush(&mut current, &mut pipeline);
                if !pipeline.commands.is_empty() {
                    script.pipelines.push(std::mem::take(&mut pipeline));
                }
            }
        }
    }
    if pending_redirect.is_some() {
        script.unparsed.push("redirection without a target".into());
    }
    flush(&mut current, &mut pipeline);
    if !pipeline.commands.is_empty() {
        script.pipelines.push(pipeline);
    }
}

/// The words one word brace-expands to; a word with too many is kept whole and
/// marked a pattern.
fn expand_word(word: Word) -> Vec<Word> {
    if !braces::has_marks(&word.text) {
        return vec![word];
    }
    match braces::expand(&word.text) {
        Some(texts) => texts.into_iter().map(|text| Word { text, ..word.clone() }).collect(),
        None => vec![Word {
            text: braces::plain(&word.text),
            glob: true,
            ..word
        }],
    }
}

/// `NAME=value` with a valid unquoted name.
fn assignment(word: &Word) -> Option<(String, Word)> {
    let (name, value) = word.text.split_once('=')?;
    let valid = !name.is_empty()
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then(|| {
        (
            name.to_string(),
            Word {
                text: value.to_string(),
                ..word.clone()
            },
        )
    })
}

/// Words of the program's arguments that are not options.
#[must_use]
pub fn operands(simple: &Simple) -> Vec<&Word> {
    let mut out = Vec::new();
    let mut options_done = false;
    for word in simple.argv.iter().skip(1) {
        if !options_done && word.text == "--" {
            options_done = true;
            continue;
        }
        if !options_done && word.text.starts_with('-') && word.text.len() > 1 {
            continue;
        }
        out.push(word);
    }
    out
}

/// Whether a short-option cluster or long option in `argv` sets `short` or `long`.
#[must_use]
pub fn has_flag(simple: &Simple, short: char, long: &str) -> bool {
    simple.argv.iter().skip(1).any(|w| {
        let t = w.text.as_str();
        if let Some(name) = t.strip_prefix("--") {
            !long.is_empty() && (name == long || name.starts_with(&format!("{long}=")))
        } else if let Some(cluster) = t.strip_prefix('-') {
            short != '\0'
                && !cluster.is_empty()
                && cluster.chars().all(|c| c.is_ascii_alphanumeric())
                && cluster.contains(short)
        } else {
            false
        }
    })
}

/// The value given to an option: `--name value`, `--name=value`, `-x value`, `-xvalue`.
#[must_use]
pub fn option_value<'a>(simple: &'a Simple, short: Option<&str>, long: &str) -> Option<&'a Word> {
    let args = &simple.argv;
    for (i, word) in args.iter().enumerate().skip(1) {
        let t = word.text.as_str();
        if t == format!("--{long}") || short.is_some_and(|s| t == format!("-{s}")) {
            return args.get(i + 1);
        }
    }
    None
}

/// The value of short option `short` behind other flags in one cluster, as getopt
/// reads it: `-qec VALUE` (last in the cluster, the value is the next word) or
/// `-qcVALUE` (the rest of the word). The flags before it must be letters or
/// digits; the option first in its word is [`option_value`]'s and
/// [`option_joined`]'s.
#[must_use]
pub fn option_clustered(simple: &Simple, short: char) -> Option<Word> {
    let args = &simple.argv;
    for (i, word) in args.iter().enumerate().skip(1) {
        if word.text == "--" {
            break;
        }
        let Some(cluster) = word.text.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
            continue;
        };
        let Some(at) = cluster
            .char_indices()
            .skip(1)
            .find(|&(_, c)| c == short)
            .map(|(at, _)| at)
        else {
            continue;
        };
        if !cluster[..at].chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let rest = &cluster[at + short.len_utf8()..];
        if rest.is_empty() {
            return args.get(i + 1).cloned();
        }
        return Some(Word {
            text: rest.to_string(),
            ..word.clone()
        });
    }
    None
}

/// The text of `--name=value` options, which [`option_value`] does not split.
#[must_use]
pub fn option_inline(simple: &Simple, long: &str) -> Option<String> {
    option_joined(simple, None, long).map(|w| w.text)
}

/// The value of `--name=value` or `-xvalue`, as a word that keeps what is known of
/// it: `--output=$HOME/.bashrc` is as dynamic as the word it came from.
#[must_use]
pub fn option_joined(simple: &Simple, short: Option<&str>, long: &str) -> Option<Word> {
    let prefix = format!("--{long}=");
    let short = short.map(|s| format!("-{s}"));
    simple.argv.iter().skip(1).find_map(|w| {
        let value = w.text.strip_prefix(&prefix).or_else(|| {
            let s = short.as_deref()?;
            w.text
                .strip_prefix(s)
                .filter(|rest| !rest.is_empty() && !w.text.starts_with("--"))
        })?;
        Some(Word {
            text: value.to_string(),
            ..w.clone()
        })
    })
}

#[cfg(test)]
mod tests;
