use serde_json::Value;

use crate::{ConfigError, Map, Result};

/// The `tls` keys the core reads: custom trust roots, and the server identity the
/// `external-controller-tls` listener presents (inline PEM or a path under the home
/// directory, as mihomo reads them).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TlsConfig {
    pub custom_certificates: Vec<String>,
    pub certificate: String,
    pub private_key: String,
    pub client_auth_type: String,
    pub client_auth_cert: String,
    pub ech_key: String,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConfig")
            .field("custom_certificates", &self.custom_certificates)
            .field("certificate", &self.certificate)
            .field("private_key", &"<redacted>")
            .field("client_auth_type", &self.client_auth_type)
            .field("client_auth_cert", &self.client_auth_cert)
            .field("ech_key", &"<redacted>")
            .finish()
    }
}

/// mihomo reads the misspelt `custom-certifactes`; the correct spelling is taken too.
pub const CUSTOM_CERTIFICATES: [&str; 2] = ["custom-certifactes", "custom-certificates"];

impl TlsConfig {
    pub fn from_map(map: &Map) -> Result<TlsConfig> {
        let custom_certificates = CUSTOM_CERTIFICATES
            .into_iter()
            .filter_map(|key| map.get(key))
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(|value| value.as_str().map(str::to_string))
            .collect();
        // A non-string identity field is refused rather than read as unset: a
        // malformed `client-auth-type` must not silently drop client auth.
        let text = |key: &str| -> Result<String> {
            match map.get(key) {
                None | Some(Value::Null) => Ok(String::new()),
                Some(Value::String(text)) => Ok(text.clone()),
                Some(_) => Err(ConfigError::new(format!("tls.{key}: expected a string"))),
            }
        };
        Ok(TlsConfig {
            custom_certificates,
            certificate: text("certificate")?,
            private_key: text("private-key")?,
            client_auth_type: text("client-auth-type")?,
            client_auth_cert: text("client-auth-cert")?,
            ech_key: text("ech-key")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificates(text: &str) -> Vec<String> {
        match serde_json::from_str(text) {
            Ok(Value::Object(map)) => TlsConfig::from_map(&map).unwrap().custom_certificates,
            _ => panic!("not an object"),
        }
    }

    #[test]
    fn both_spellings_of_custom_certificates_are_read() {
        assert_eq!(certificates(r#"{"custom-certifactes": ["a"]}"#), ["a"]);
        assert_eq!(certificates(r#"{"custom-certificates": ["b"]}"#), ["b"]);
        assert_eq!(
            certificates(r#"{"custom-certifactes": ["a"], "custom-certificates": ["b"]}"#),
            ["a", "b"]
        );
        assert!(certificates(r#"{"custom-certifactes": null}"#).is_empty());
    }

    #[test]
    fn a_non_string_identity_field_is_refused() {
        for text in [
            r#"{"certificate": 1}"#,
            r#"{"private-key": true}"#,
            r#"{"client-auth-type": ["require-and-verify"]}"#,
            r#"{"client-auth-cert": {"path": "ca.pem"}}"#,
            r#"{"ech-key": 1.5}"#,
        ] {
            let Ok(Value::Object(map)) = serde_json::from_str(text) else {
                panic!("not an object");
            };
            assert!(TlsConfig::from_map(&map).is_err(), "{text}");
        }
        let Ok(Value::Object(map)) =
            serde_json::from_str(r#"{"certificate": null, "client-auth-type": "request"}"#)
        else {
            panic!("not an object");
        };
        let tls = TlsConfig::from_map(&map).unwrap();
        assert_eq!(tls.certificate, "");
        assert_eq!(tls.client_auth_type, "request");
    }

    #[test]
    fn debug_redacts_the_private_key_and_ech_key() {
        let tls = TlsConfig {
            private_key: "PRIVATE-KEY-MATERIAL".to_string(),
            ech_key: "ECH-KEY-MATERIAL".to_string(),
            ..TlsConfig::default()
        };
        let shown = format!("{tls:?}");
        assert!(!shown.contains("PRIVATE-KEY-MATERIAL"), "{shown}");
        assert!(!shown.contains("ECH-KEY-MATERIAL"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }
}
