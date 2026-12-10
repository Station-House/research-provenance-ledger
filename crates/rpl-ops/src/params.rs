//! The JSON description of a genesis (`rpl-ops genesis --params <file.json>`).
//!
//! ```json
//! {
//!   "origin": "log.example.org/rpl",
//!   "log_keys": [{ "alg": 1, "public_key": "<base64>" }],
//!   "witnesses": [{ "name": "witness.example", "alg": "subtree/v1", "key": "<base64>" }],
//!   "k": 1,
//!   "timestamp_authorities": [{ "name": "tsa.example", "ca_pins": ["<64 hex digits>"] }],
//!   "k_tsa": 3,
//!   "bootstrap": "witnessed"
//! }
//! ```
//!
//! - `origin`: the log's origin line and key name (`rpl_tlog::genesis` lists the rules).
//! - `log_keys`: the log's composite keys, in order; `alg` is the `rpl-sig` code and
//!   `public_key` the key's bytes in standard base64 with padding. The genesis format allows
//!   codes 1, 2 and 3, but `rpl-ops genesis` refuses any code but 1: the sequencer Worker loads
//!   code-1 signing keys only, so a key of another code could never sign (a standby key of
//!   code 2 or 3 would fail at failover, in an immutable genesis).
//! - `witnesses`: optional (default empty); `alg` is `"subtree/v1"` (an ML-DSA-44 key, FIPS 204
//!   `pkEncode`) or `"composite/<code>"` (reserved: a genesis may list one, but verifiers reject
//!   it in this release); `key` is standard base64.
//! - `k`: optional (default 0), the witness threshold.
//! - `timestamp_authorities`: optional (default empty); `ca_pins` lists one to four SHA-256
//!   hashes of certificates (DER) of the CAs that issue the authority's signing certificates,
//!   each as 64 hexadecimal digits (genesis format 3: `rpl-tsa` counts a token only if one of
//!   them, carried in the token, directly issued its signing certificate). Take each from a real
//!   token's certificates: the CA certificate whose subject is the signing certificate's issuer
//!   (`crates/rpl-tsa/tests/fixtures/README.md` lists the six D61 authorities'). A signing
//!   certificate's own hash isn't a CA pin: its tokens would count for nothing. No hash may
//!   repeat within or across authorities. Each authority must be run by a different
//!   organisation (D55): record its legal operator and URL alongside the genesis. (Up to
//!   `rpl-ops` 0.1.2 the field was `pins`, of signing certificates, genesis format 2; it is now
//!   refused as unknown, so an old description can't be read as CA pins by mistake.)
//! - `k_tsa`: optional (default 0), the timestamp-authority threshold.
//! - `bootstrap`: `"timestamp-authority"` or `"witnessed"`.
//!
//! Unknown fields are rejected. The order of every list is part of the genesis encoding, and so
//! of its pin. `rpl_tlog::Genesis::new` then validates the policy (`2k > n`, `3 ≤ k_tsa ≤ m`, the
//! phase's requirements and so on).

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_tlog::{
    BootstrapPhase, GenesisParams, GenesisWitness, TimestampAuthority, WitnessAlg,
    rpl_sig::{Algorithm, PublicKey},
};
use serde::{Deserialize, Serialize};

/// A genesis description, as JSON.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisJson {
    /// The log's origin.
    pub origin: String,
    /// The log's composite keys.
    pub log_keys: Vec<LogKeyJson>,
    /// The witnesses.
    #[serde(default)]
    pub witnesses: Vec<WitnessJson>,
    /// The witness threshold.
    #[serde(default)]
    pub k: u16,
    /// The timestamp authorities.
    #[serde(default)]
    pub timestamp_authorities: Vec<TsaJson>,
    /// The timestamp-authority threshold.
    #[serde(default)]
    pub k_tsa: u16,
    /// `"timestamp-authority"` or `"witnessed"`.
    pub bootstrap: String,
}

/// A log key.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogKeyJson {
    /// The `rpl-sig` algorithm code.
    pub alg: u16,
    /// The public key, standard base64.
    pub public_key: String,
}

/// A witness.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WitnessJson {
    /// The witness's key name.
    pub name: String,
    /// `"subtree/v1"` or `"composite/<code>"`.
    pub alg: String,
    /// The verifier key, standard base64.
    pub key: String,
}

/// A timestamp authority.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TsaJson {
    /// The authority's name.
    pub name: String,
    /// SHA-256 of each of its issuing CAs' certificates (one to four), 64 hexadecimal digits
    /// each (genesis format 3).
    pub ca_pins: Vec<String>,
}

/// Decodes lowercase or uppercase hexadecimal.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(2 * bytes.len()), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn decode_b64(what: &str, s: &str) -> Result<Vec<u8>, String> {
    BASE64_STANDARD
        .decode(s)
        .map_err(|e| format!("{what}: invalid base64: {e}"))
}

impl GenesisJson {
    /// The genesis parameters this describes (not yet validated as a policy).
    ///
    /// # Errors
    ///
    /// A message naming the field that doesn't decode.
    pub fn to_params(&self) -> Result<GenesisParams, String> {
        let log_keys = self
            .log_keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let alg = Algorithm::try_from(k.alg)
                    .map_err(|_| format!("log_keys[{i}].alg: unknown rpl-sig code {}", k.alg))?;
                let bytes = decode_b64(&format!("log_keys[{i}].public_key"), &k.public_key)?;
                PublicKey::from_bytes(alg, &bytes)
                    .map_err(|e| format!("log_keys[{i}].public_key: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let witnesses = self
            .witnesses
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let alg = parse_witness_alg(&w.alg).ok_or_else(|| {
                    format!(
                        "witnesses[{i}].alg: expected \"subtree/v1\" or \"composite/<code>\", got {:?}",
                        w.alg
                    )
                })?;
                Ok(GenesisWitness {
                    name: w.name.clone(),
                    alg,
                    key: decode_b64(&format!("witnesses[{i}].key"), &w.key)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let timestamp_authorities = self
            .timestamp_authorities
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let pins = t
                    .ca_pins
                    .iter()
                    .enumerate()
                    .map(|(j, pin)| {
                        decode_hex(pin).and_then(|b| b.try_into().ok()).ok_or_else(|| {
                            format!(
                                "timestamp_authorities[{i}].ca_pins[{j}]: expected 64 hex digits"
                            )
                        })
                    })
                    .collect::<Result<Vec<[u8; 32]>, String>>()?;
                Ok(TimestampAuthority {
                    name: t.name.clone(),
                    pins,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let bootstrap = match self.bootstrap.as_str() {
            "timestamp-authority" => BootstrapPhase::TimestampAuthority,
            "witnessed" => BootstrapPhase::Witnessed,
            other => {
                return Err(format!(
                    "bootstrap: expected \"timestamp-authority\" or \"witnessed\", got {other:?}"
                ));
            }
        };
        Ok(GenesisParams {
            origin: self.origin.clone(),
            log_keys,
            witnesses,
            k: self.k,
            timestamp_authorities,
            k_tsa: self.k_tsa,
            bootstrap,
        })
    }
}

fn parse_witness_alg(s: &str) -> Option<WitnessAlg> {
    if s == "subtree/v1" {
        return Some(WitnessAlg::SubtreeV1MlDsa44);
    }
    let code: u16 = s.strip_prefix("composite/")?.parse().ok()?;
    Algorithm::try_from(code).ok().map(WitnessAlg::Composite)
}

/// The dev genesis's placeholder timestamp authorities: `dev-placeholder-1` to `-3`, one CA pin
/// each.
/// The pins are zero but for the last byte (1, 2, 3), since a genesis needs distinct pins; they
/// name no real authority.
#[must_use]
pub fn dev_placeholder_tsas() -> Vec<TsaJson> {
    (1..=3u8)
        .map(|i| {
            let mut hash = [0u8; 32];
            hash[31] = i;
            TsaJson {
                name: format!("dev-placeholder-{i}"),
                ca_pins: vec![encode_hex(&hash)],
            }
        })
        .collect()
}

/// A dev genesis: `origin`, one log key, the timestamp-authority phase with the three
/// placeholder authorities (`k_tsa = 3`, the SPEC minimum), no witnesses.
#[must_use]
pub fn dev_genesis_json(origin: &str, key: &PublicKey) -> GenesisJson {
    dev_genesis_json_with_keys(origin, &[key])
}

/// [`dev_genesis_json`] with the log keys `keys`, in order (the active key first, then a
/// standby key, as D61's genesis pins them).
#[must_use]
pub fn dev_genesis_json_with_keys(origin: &str, keys: &[&PublicKey]) -> GenesisJson {
    GenesisJson {
        origin: origin.to_owned(),
        log_keys: keys
            .iter()
            .map(|key| LogKeyJson {
                alg: key.algorithm().code(),
                public_key: BASE64_STANDARD.encode(key.as_bytes()),
            })
            .collect(),
        witnesses: vec![],
        k: 0,
        timestamp_authorities: dev_placeholder_tsas(),
        k_tsa: 3,
        bootstrap: "timestamp-authority".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpl_tlog::{Genesis, rpl_sig::SigningKey};

    fn key() -> SigningKey {
        SigningKey::from_seeds(
            Algorithm::MlDsa87SlhDsaSha2_128s,
            &[1; 32],
            &[2; 16],
            &[3; 16],
            &[4; 16],
        )
        .unwrap()
    }

    #[test]
    fn dev_genesis_is_valid_and_round_trips_through_json() {
        let k = key();
        let json = dev_genesis_json("rpl-dev.example/log", k.public_key());
        let text = serde_json::to_string_pretty(&json).unwrap();
        let back: GenesisJson = serde_json::from_str(&text).unwrap();
        assert_eq!(back, json);
        let genesis = Genesis::new(back.to_params().unwrap()).unwrap();
        assert_eq!(genesis.origin(), "rpl-dev.example/log");
        assert_eq!(genesis.log_keys(), std::slice::from_ref(k.public_key()));
        assert_eq!(genesis.k_tsa(), 3);
        assert_eq!(genesis.bootstrap(), BootstrapPhase::TimestampAuthority);
        let names: Vec<_> = genesis
            .timestamp_authorities()
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "dev-placeholder-1",
                "dev-placeholder-2",
                "dev-placeholder-3"
            ]
        );
        for (i, t) in genesis.timestamp_authorities().iter().enumerate() {
            assert_eq!(t.pins.len(), 1);
            assert!(t.pins[0][..31].iter().all(|&b| b == 0));
            assert_eq!(usize::from(t.pins[0][31]), i + 1);
        }
    }

    #[test]
    fn json_is_strict() {
        let k = key();
        let good = serde_json::to_value(dev_genesis_json("a.example/l", k.public_key())).unwrap();
        let parse = |v: serde_json::Value| {
            serde_json::from_value::<GenesisJson>(v)
                .map_err(|e| e.to_string())
                .and_then(|j| j.to_params())
        };
        assert!(parse(good.clone()).is_ok());
        let mut extra = good.clone();
        extra["extra"] = serde_json::json!(1);
        assert!(parse(extra).is_err());
        let mut bad_alg = good.clone();
        bad_alg["log_keys"][0]["alg"] = serde_json::json!(4);
        assert!(parse(bad_alg).unwrap_err().contains("log_keys[0].alg"));
        let mut bad_key = good.clone();
        bad_key["log_keys"][0]["public_key"] = serde_json::json!("AAAA");
        assert!(
            parse(bad_key)
                .unwrap_err()
                .contains("log_keys[0].public_key")
        );
        let mut bad_hash = good.clone();
        bad_hash["timestamp_authorities"][0]["ca_pins"] = serde_json::json!(["00"]);
        assert!(parse(bad_hash).unwrap_err().contains("ca_pins[0]"));
        // The fields of earlier formats: format 1's `cert_hash`, format 2's `pins` (signing
        // certificates), never read as CA pins.
        for old in [
            serde_json::json!({ "name": "t", "cert_hash": "00".repeat(32) }),
            serde_json::json!({ "name": "t", "pins": ["00".repeat(32)] }),
        ] {
            let mut old_field = good.clone();
            old_field["timestamp_authorities"][0] = old;
            assert!(parse(old_field).is_err());
        }
        // Two pins for one authority are fine; none, five, or a repeated pin aren't (D56).
        let pin = |b: u8| encode_hex(&[b; 32]);
        let tsa_genesis = |pins: Vec<String>| {
            let mut v = good.clone();
            v["timestamp_authorities"][0]["ca_pins"] = serde_json::json!(pins);
            parse(v).and_then(|p| Genesis::new(p).map_err(|e| e.to_string()))
        };
        assert!(tsa_genesis(vec![pin(9), pin(10)]).is_ok());
        assert!(tsa_genesis(vec![]).is_err());
        assert!(tsa_genesis((10..15).map(pin).collect()).is_err());
        assert!(tsa_genesis(vec![pin(9), pin(9)]).is_err());
        let mut bad_phase = good.clone();
        bad_phase["bootstrap"] = serde_json::json!("unattested");
        assert!(parse(bad_phase).unwrap_err().contains("bootstrap"));
        let mut bad_witness = good;
        bad_witness["witnesses"] =
            serde_json::json!([{ "name": "w", "alg": "ed25519", "key": "" }]);
        assert!(parse(bad_witness).unwrap_err().contains("witnesses[0].alg"));
        assert_eq!(
            parse_witness_alg("composite/1"),
            Some(WitnessAlg::Composite(Algorithm::MlDsa87SlhDsaSha2_128s))
        );
        assert_eq!(parse_witness_alg("composite/9"), None);
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(decode_hex("00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(decode_hex("00FF"), Some(vec![0, 255]));
        assert_eq!(decode_hex("0"), None);
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex("+f"), None);
        assert_eq!(encode_hex(&[0, 255, 16]), "00ff10");
    }
}
