//! Unit tests of canonical JSON; parity with the reference is in
//! `tests/canonical_vectors.rs`.

use super::*;
use serde_json::json;

#[test]
fn keys_reserved_by_serde_json_are_refused() {
    // Found by the canonical_json fuzz target: the key came last in the input,
    // canonical ordering put it first, and the text no longer parsed back.
    for reserved in RESERVED_KEYS {
        let mut map = Map::new();
        map.insert("%%".into(), json!(1));
        map.insert(reserved.into(), json!(1));
        let nested = json!({"outer": [Value::Object(map.clone())]});
        for value in [Value::Object(map), nested] {
            assert_eq!(canonicalize(&value), Err(CanonicalError::InvalidJson), "{reserved}");
            assert_eq!(check_canonical(&value), Err(CanonicalError::InvalidJson), "{reserved}");
        }
    }
    // As a string value it is ordinary text.
    let value = json!({"k": RESERVED_KEYS[0]});
    assert_eq!(
        serde_json::from_str::<Value>(&canonicalize(&value).unwrap()).unwrap(),
        value
    );
}

#[test]
fn rfc8785_orders_keys_by_utf16_code_units() {
    // U+1F600 (surrogate pair D83D DE00) sorts before U+FFFD in UTF-16 order
    // although it is the larger code point.
    let value = json!({"\u{fffd}": 1, "\u{1f600}": 2, "a": 3, "B": 4});
    assert_eq!(
        canonicalize(&value).unwrap(),
        "{\"B\":4,\"a\":3,\"\u{1f600}\":2,\"\u{fffd}\":1}"
    );
}

#[test]
fn numbers_follow_ecmascript_formatting() {
    let cases = [
        (json!(0), "0"),
        (json!(-0.0), "0"),
        (json!(1.0), "1"),
        (json!(1e21), "1e+21"),
        (json!(1e-7), "1e-7"),
        (json!(123_456_789_012_345_680_000.0), "123456789012345680000"),
        (json!(0.1), "0.1"),
        (json!(-5), "-5"),
        (json!(9_007_199_254_740_993_u64), "9007199254740992"),
    ];
    for (value, expected) in cases {
        assert_eq!(canonicalize(&value).unwrap(), expected, "{value}");
    }
}

#[test]
fn strings_escape_like_json_stringify() {
    let value = json!("a\"b\\c\u{8}\u{c}\n\r\t\u{1}\u{7f}\u{2028}é");
    assert_eq!(
        canonicalize(&value).unwrap(),
        "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\u{7f}\u{2028}é\""
    );
}

#[test]
fn depth_limit_is_enforced() {
    let mut value = json!(0);
    for _ in 0..=MAX_DEPTH {
        value = json!([value]);
    }
    assert_eq!(canonicalize(&value), Err(CanonicalError::ResourceLimit));
}

#[test]
fn value_count_limit_is_enforced() {
    let value = Value::Array(vec![json!(1); MAX_VALUES]);
    assert_eq!(canonicalize(&value), Err(CanonicalError::ResourceLimit));
    let value = Value::Array(vec![json!(1); MAX_VALUES - 1]);
    assert!(canonicalize(&value).is_ok());
}

#[test]
fn collection_encoding_retains_depth_string_key_and_total_byte_limits() {
    let mut nested = json!(0);
    for _ in 0..=MAX_DEPTH {
        nested = json!([nested]);
    }
    let long = "a".repeat(MAX_BYTES);
    for invalid in [
        nested,
        json!({ "$serde_json::private::RawValue": "invalid" }),
        Value::String(format!("{long}a")),
        json!(vec![&long; 16]),
    ] {
        assert!(canonicalize_storage_collection(&invalid).is_err());
        assert!(storage_collection_size(&invalid).is_err());
    }
    let many = json!(vec![0; MAX_VALUES]);
    let encoded = canonicalize_storage_collection(&many).unwrap();
    assert_eq!(storage_collection_size(&many), Ok((encoded.len(), MAX_VALUES + 1)));
    assert_eq!(check_canonical(&many), Err(CanonicalError::ResourceLimit));
    assert_eq!(sha256_canonical(&many), Err(CanonicalError::ResourceLimit));
}

#[test]
fn legacy_encoding_uses_collation_order() {
    // localeCompare places "_" before letters and is case-insensitive at primary strength.
    let value = json!({"b": 1, "a_b": 2, "ab": 3, "A": 4, "a": 5});
    assert_eq!(
        legacy_stable_stringify(&value),
        "{\"a\":5,\"A\":4,\"a_b\":2,\"ab\":3,\"b\":1}"
    );
}

#[test]
fn limit_check_matches_canonicalize() {
    let big = Value::String("é\"\u{1}".repeat(MAX_BYTES / 9));
    let cases = [
        json!({"a": [1, 2.5, "x\ny", null, true], "b": {"c": -0.0}}),
        Value::Array(vec![json!(1); MAX_VALUES - 1]),
        Value::Array(vec![json!(1); MAX_VALUES]),
        big.clone(),
        json!([big.clone(), big]),
    ];
    for value in cases {
        assert_eq!(check_canonical(&value).is_ok(), canonicalize(&value).is_ok());
        if let Ok(text) = canonicalize(&value) {
            let mut counter = LimitCounter::<MAX_VALUES, MAX_BYTES> { bytes: 0, values: 0 };
            counter.visit(&value, 0).unwrap();
            assert_eq!(counter.bytes, text.len());
        }
    }
}

#[test]
fn canonical_equality_matches_canonical_text() {
    let pairs = [
        (json!({"a": 1, "b": [1.0, "x"]}), json!({"b": [1, "x"], "a": 1.0})),
        (json!(0), json!(-0.0)),
        (json!(9_007_199_254_740_993_u64), json!(9_007_199_254_740_992_u64)),
        (json!({"a": 1}), json!({"a": 1, "b": null})),
        (json!([1, 2]), json!([2, 1])),
        (json!("1"), json!(1)),
    ];
    for (a, b) in pairs {
        assert_eq!(
            canonical_eq(&a, &b),
            canonicalize(&a).unwrap() == canonicalize(&b).unwrap(),
            "{a} vs {b}"
        );
    }
}

#[test]
fn digest_format() {
    let digest = sha256_text("");
    assert_eq!(
        digest,
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(is_sha256_digest(&digest));
    assert!(!is_sha256_digest("sha256:E3B0"));
}

#[test]
fn counted_lengths_match_the_encoding() {
    let strings = [
        "",
        "plain",
        "quote\"back\\slash",
        "\u{1}\u{8}\u{c}\n\r\t\u{1f}",
        "é€😀",
        "\u{7f}\u{fffd}",
    ];
    for text in strings {
        assert_eq!(quoted_len(text), canonicalize(&json!(text)).unwrap().len(), "{text:?}");
    }
    let numbers = [
        json!(0),
        json!(-0.0),
        json!(7),
        json!(-7),
        json!(10),
        json!(999_999),
        json!(-1_000_000),
        json!(9_007_199_254_740_992_i64),
        json!(-9_007_199_254_740_992_i64),
        json!(9_007_199_254_740_993_i64),
        json!(9_999_999_999_999_999_i64),
        json!(u64::MAX),
        json!(i64::MIN),
        json!(1.5),
        json!(1e21),
        json!(1e-7),
    ];
    let mut buffer = ryu_js::Buffer::new();
    for number in numbers {
        let Value::Number(n) = &number else { unreachable!() };
        assert_eq!(
            number_len(n, &mut buffer).unwrap(),
            canonicalize(&number).unwrap().len(),
            "{number}"
        );
    }
}
