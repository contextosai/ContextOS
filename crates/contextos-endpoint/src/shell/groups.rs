//! Compound commands (`( … )`, `{ …; }`, loops, `if`, `case`): what is piped or
//! redirected into one reaches every command in it, and what it prints is what its
//! commands print.

use super::{Pipeline, RedirOp, Script, Simple};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Paren,
    Brace,
    Loop,
    If,
    Case,
}

/// The compound command an unquoted word opens where a command may start.
pub(super) fn opens(word: &str) -> Option<Kind> {
    match word {
        "{" => Some(Kind::Brace),
        "while" | "until" | "for" | "select" => Some(Kind::Loop),
        "if" => Some(Kind::If),
        "case" => Some(Kind::Case),
        _ => None,
    }
}

/// The compound command an unquoted word closes where a command may start.
pub(super) fn closes(word: &str) -> Option<Kind> {
    match word {
        "}" => Some(Kind::Brace),
        "done" => Some(Kind::Loop),
        "fi" => Some(Kind::If),
        "esac" => Some(Kind::Case),
        _ => None,
    }
}

struct Frame {
    kind: Kind,
    /// Index of its first pipeline.
    start: usize,
    /// The pipelines whose output it reads.
    feed: Option<(usize, usize)>,
}

/// The compound commands open while a script is read.
#[derive(Default)]
pub(super) struct Groups {
    stack: Vec<Frame>,
    /// The compound command that just closed: a redirection or `|` here is its own.
    pub(super) closed: Option<(usize, usize)>,
}

impl Groups {
    /// Adds `pipeline` to the script; what it reads is what was piped to it, else what
    /// the innermost compound command around it reads.
    pub(super) fn push(&self, pipeline: &mut Pipeline, script: &mut Script) {
        let mut done = std::mem::take(pipeline);
        if done.commands.is_empty() {
            return;
        }
        done.input = done.input.or_else(|| self.stack.iter().rev().find_map(|f| f.feed));
        script.pipelines.push(done);
    }

    /// Opens a compound command; `piped`: it stands after a `|`.
    pub(super) fn open(&mut self, kind: Kind, piped: bool, pipeline: &mut Pipeline, script: &mut Script) {
        let before = script.pipelines.len();
        let input = pipeline.input;
        self.push(pipeline, script);
        let pushed = script.pipelines.len() > before;
        self.stack.push(Frame {
            kind,
            start: script.pipelines.len(),
            feed: match (piped, pushed) {
                (true, true) => Some((before, before + 1)),
                (true, false) => input,
                _ => None,
            },
        });
        self.closed = None;
    }

    /// Closes the innermost compound command if it is a `kind`.
    pub(super) fn close(&mut self, kind: Kind, pipeline: &mut Pipeline, script: &mut Script) {
        self.push(pipeline, script);
        if let Some(frame) = self.stack.pop_if(|f| f.kind == kind) {
            self.closed = Some((frame.start, script.pipelines.len()));
        }
    }

    /// Gives the commands of the compound command that just closed the standard input
    /// redirected to it (`while read l; do …; done < file`).
    pub(super) fn redirect_input(&self, holder: &Simple, script: &mut Script) {
        let Some((start, end)) = self.closed else { return };
        let Some(redirect) = holder.redirects.last() else {
            return;
        };
        let input = matches!(
            redirect.op,
            RedirOp::In | RedirOp::ReadWrite | RedirOp::HereString | RedirOp::HereDoc
        );
        if !input || redirect.fd.is_some_and(|fd| fd != 0) {
            return;
        }
        for pipeline in &mut script.pipelines[start..end] {
            let Some(first) = pipeline.commands.first_mut() else {
                continue;
            };
            let own = first.redirects.iter().any(|r| {
                !matches!(r.op, RedirOp::Out | RedirOp::Append | RedirOp::Dup) && r.fd.is_none_or(|fd| fd == 0)
            });
            if !own && pipeline.input.is_none() {
                first.redirects.push(redirect.clone());
                first.heredoc = first.heredoc.take().or_else(|| holder.heredoc.clone());
                for nested in &holder.nested {
                    if !first.nested.contains(nested) {
                        first.nested.push(nested.clone());
                    }
                }
            }
        }
    }
}
