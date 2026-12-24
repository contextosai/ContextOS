//! Validation shared by the live issuer probe and Tower's verifier.
use jsonwebtoken::{
    Algorithm, DecodingKey,
    jwk::{Jwk, JwkSet},
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::str::FromStr;

pub(crate) fn endpoint(raw: &str, development: bool) -> bool {
    reqwest::Url::parse(raw).is_ok_and(|u| {
        (u.scheme() == "https" || (development && u.scheme() == "http"))
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
    })
}

pub(crate) fn compatible(jwk: &Jwk, alg: Algorithm) -> bool {
    let Ok(j) = serde_json::to_value(jwk) else {
        return false;
    };
    if !j["use"].is_null() && j["use"] != "sig"
        || !j["key_ops"].is_null()
            && !j["key_ops"]
                .as_array()
                .is_some_and(|ops| ops.iter().any(|v| v == "verify"))
        || !j["alg"].is_null() && j["alg"].as_str().and_then(|v| Algorithm::from_str(v).ok()) != Some(alg)
    {
        return false;
    }
    match alg {
        Algorithm::EdDSA => j["kty"] == "OKP" && j["crv"] == "Ed25519",
        Algorithm::ES256 => j["kty"] == "EC" && j["crv"] == "P-256",
        Algorithm::ES384 => j["kty"] == "EC" && j["crv"] == "P-384",
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => j["kty"] == "RSA",
        _ => false,
    }
}

pub(crate) fn signing_keys(mut set: JwkSet, allowed: &[String]) -> Result<JwkSet, String> {
    set.keys.retain(|key| {
        key.common.key_id.as_ref().is_some_and(|s| !s.is_empty())
            && allowed
                .iter()
                .any(|a| Algorithm::from_str(a).is_ok_and(|alg| compatible(key, alg)))
            && DecodingKey::from_jwk(key).is_ok()
    });
    let mut seen = BTreeSet::new();
    if set.keys.is_empty() || set.keys.iter().any(|k| !seen.insert(&k.common.key_id)) {
        return Err("no usable signing keys or ambiguous signing key identifiers".into());
    }
    Ok(set)
}

pub(crate) fn valid_claims(claims: &Value, client: &str, leeway: u64) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    claims["sub"].as_str().is_some_and(|s| !s.trim().is_empty())
        && claims["iat"]
            .as_u64()
            .is_some_and(|s| s <= now.saturating_add(leeway) && claims["exp"].as_u64().is_some_and(|e| s < e))
        && match claims.get("azp") {
            Some(party) => party == client,
            None => claims["aud"].as_array().is_none_or(|a| a.len() <= 1),
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(kid: &str, extra: &Value) -> Value {
        let mut key = json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        for (name, value) in extra.as_object().unwrap() {
            key[name] = value.clone();
        }
        key
    }

    fn usable(keys: &[Value], allowed: &str) -> Option<usize> {
        let set = serde_json::from_value(json!({"keys": keys})).unwrap();
        signing_keys(set, &[allowed.to_owned()]).ok().map(|s| s.keys.len())
    }

    #[test]
    fn only_unambiguous_signing_keys_for_an_allowed_algorithm_are_kept() {
        let good = key("a", &json!({"use": "sig", "alg": "EdDSA"}));
        assert_eq!(usable(std::slice::from_ref(&good), "EdDSA"), Some(1));
        assert_eq!(usable(std::slice::from_ref(&good), "RS256"), None, "another algorithm");
        let encryption = key("b", &json!({"use": "enc"}));
        assert_eq!(usable(&[good.clone(), encryption.clone()], "EdDSA"), Some(1));
        assert_eq!(usable(&[encryption], "EdDSA"), None);
        assert_eq!(usable(&[key("a", &json!({"key_ops": ["sign"]}))], "EdDSA"), None);
        assert_eq!(usable(&[good.clone(), good], "EdDSA"), None, "duplicate key id");
    }

    #[test]
    fn endpoints_are_https_without_credentials_or_a_fragment() {
        assert!(endpoint("https://login.example.com/keys", false));
        assert!(endpoint("http://127.0.0.1:8080/keys", true));
        for bad in [
            "http://login.example.com",
            "https://u:p@login.example.com",
            "https://login.example.com/#x",
            "login",
        ] {
            assert!(!endpoint(bad, false), "{bad}");
        }
    }
}
