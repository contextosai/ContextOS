//! Keyset pagination for Tower's list routes: `?limit=` and an opaque `?cursor=`,
//! answered with `next_cursor` while more rows remain.
//!
//! A cursor names the last key a page returned, tagged with the list it belongs to,
//! so it cannot be replayed against another list. Pages are ordered by key and each
//! starts strictly after the cursor's key, so rows inserted or removed while a client
//! pages never shift or repeat the rows it has yet to read. Without a cursor a route
//! answers its first page, so clients that read only the first page keep working
//! while the list fits in it.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::api::ApiError;

/// Rows a page holds when the request names no `limit`.
pub const DEFAULT_LIMIT: usize = 500;
/// The largest `limit` a request may ask for.
pub const MAX_LIMIT: usize = 1_000;
/// Longest cursor accepted (a key is a store document id, at most a few hundred bytes).
const MAX_CURSOR: usize = 1_024;

/// `?limit=&cursor=`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
}

impl PageQuery {
    /// The page size: the default when absent, refused when 0 or above the maximum.
    pub fn limit(&self) -> Result<usize, ApiError> {
        match self.limit {
            None => Ok(DEFAULT_LIMIT),
            Some(n) if (1..=MAX_LIMIT).contains(&n) => Ok(n),
            Some(_) => Err(ApiError::bad(format!("limit must be 1–{MAX_LIMIT}"))),
        }
    }

    /// The key to start after, for the list `list`.
    pub fn after(&self, list: &str) -> Result<Option<String>, ApiError> {
        self.cursor.as_deref().map(|c| decode(list, c)).transpose()
    }
}

/// An opaque cursor for the list `list` that resumes after `key`.
pub fn encode(list: &str, key: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{list}\n{key}"))
}

/// The key a cursor resumes after; refused when malformed or made for another list.
pub fn decode(list: &str, cursor: &str) -> Result<String, ApiError> {
    let invalid = || ApiError::bad("cursor is not valid for this list; start again without one");
    if cursor.len() > MAX_CURSOR {
        return Err(invalid());
    }
    let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| invalid())?;
    let text = String::from_utf8(bytes).map_err(|_| invalid())?;
    let (tag, key) = text.split_once('\n').ok_or_else(invalid)?;
    if tag != list || key.is_empty() {
        return Err(invalid());
    }
    Ok(key.to_owned())
}

/// One page of `rows` sorted by key, starting after `after`: the rows and the cursor
/// for the next page, if any rows remain.
pub fn slice<T>(rows: Vec<(String, T)>, list: &str, after: Option<&str>, limit: usize) -> (Vec<T>, Option<String>) {
    let mut rows: Vec<(String, T)> = rows
        .into_iter()
        .filter(|(k, _)| after.is_none_or(|a| k.as_str() > a))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next = more.then(|| rows.last().map(|(k, _)| encode(list, k))).flatten();
    (rows.into_iter().map(|(_, v)| v).collect(), next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_round_trip_and_are_bound_to_their_list() {
        let c = encode("agents", "support/refund-bot");
        assert_eq!(decode("agents", &c).unwrap(), "support/refund-bot");
        assert!(decode("endpoints", &c).is_err());
        assert!(decode("agents", "not base64!").is_err());
        assert!(decode("agents", &URL_SAFE_NO_PAD.encode("agents")).is_err());
        assert!(decode("agents", &encode("agents", "")).is_err());
        assert!(decode("agents", &"A".repeat(2_000)).is_err());
    }

    #[test]
    fn limits_default_and_are_bounded() {
        let q = |limit| PageQuery { limit, cursor: None };
        assert_eq!(q(None).limit().unwrap(), DEFAULT_LIMIT);
        assert_eq!(q(Some(7)).limit().unwrap(), 7);
        assert!(q(Some(0)).limit().is_err());
        assert!(q(Some(MAX_LIMIT + 1)).limit().is_err());
    }

    #[test]
    fn pages_are_stable_when_rows_are_inserted_between_requests() {
        let keys = |ks: &[&str]| {
            ks.iter()
                .map(|k| ((*k).to_owned(), (*k).to_owned()))
                .collect::<Vec<_>>()
        };
        let (first, next) = slice(keys(&["d", "b", "a", "c"]), "l", None, 2);
        assert_eq!(first, ["a", "b"]);
        let after = decode("l", &next.unwrap()).unwrap();
        // "aa" lands before the cursor and "bb" after it: neither repeats nor skips a row.
        let (second, next) = slice(keys(&["a", "aa", "b", "bb", "c", "d"]), "l", Some(&after), 2);
        assert_eq!(second, ["bb", "c"]);
        let after = decode("l", &next.unwrap()).unwrap();
        let (last, next) = slice(keys(&["a", "b", "bb", "c", "d"]), "l", Some(&after), 2);
        assert_eq!((last, next), (vec!["d".to_owned()], None));
    }
}
