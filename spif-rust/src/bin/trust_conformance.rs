//! Conformance adapter for the SPIF v1.3 trust layer (vectors/ kit).
//!
//! Used by case 02 (cross_implementation_rust) of
//! `vectors/run_conformance.py`:
//!
//!   trust_conformance verify <artifact.spif>
//!       [--revocation-file F] [--tsa-keys F] [--known-keys F]
//!       [--bundle F ...] [--require-pq] [--classical]
//!       Prints the verification report as JSON with the same fields the
//!       Python adapter produces: {trust_status, signature_status,
//!       timestamp_status, forged_revocations, references:[{kind,status}]}.
//!
//!   trust_conformance sign <out.spif>
//!       Writes a signed artifact mirroring the vector builder's shape
//!       (one node n1/fact, provenance source_model="conformance-model",
//!       timestamp 1_700_000_000_000), signed with the published
//!       TEST-ONLY conformance key (seed sha256 of
//!       "spif-v13-conformance-test-key:signer", as in
//!       vectors/build_vectors.py). Never use that key for real artifacts.
//!
//!   trust_conformance verify-chain <event.spif> [event.spif ...]
//!       [--profile-pins <pins.json>]
//!       The §7.11 profile mode (cases 39-52 of the kit): verifies a
//!       whole agent-provenance event chain with
//!       `spif_rust::provenance::verify_chain` and prints the profile
//!       report as JSON with the same fields the Python adapter
//!       produces: {chain_status, links:[{kind, status, attestation,
//!       documents:[{trust_status, signature_status}],
//!       scope_findings:[{kind, segment_id, ...}]}],
//!       anchors:[{event_index, state, authority, time_ms}]}. The pins
//!       file is the case's aux JSON: {"pinning_set": [...],
//!       "entry_pins": [...], "tsa_pins": [...] (optional)}.
//!
//!   trust_conformance verify-stream <artifact.spif> --token <token>
//!       [--prefix-file <prefix.bin>]
//!       The §10.5 stream-resume mode (cases 57-61 of the kit): runs
//!       the artifact through `spif_rust::streaming::SPIFStreamReader`
//!       bound to the given resume token (and the prefix bytes, when
//!       supplied) and prints the stream report as JSON with the same
//!       fields the Python adapter produces: {resumed, verified,
//!       payload_value}. A token/prefix pair that does not bind is a
//!       legitimate verdict (all-false), not a usage error.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use spif_rust::provenance::verify_chain;
use spif_rust::streaming::{SPIFStreamReader, StreamEvent};
use spif_rust::trust::{content_id, pubkey_b64, verify_artifact, VerifyOptions};
use spif_rust::types::*;
use spif_rust::SPIFWriter;
use std::collections::HashMap;
use std::path::PathBuf;

const TS0: u64 = 1_700_000_000_000;

fn test_signing_key() -> SigningKey {
    let seed = Sha256::digest(b"spif-v13-conformance-test-key:signer");
    SigningKey::from_bytes(seed.as_slice().try_into().expect("sha256 is 32 bytes"))
}

fn find_signature_chunk_offset(data: &[u8]) -> Option<usize> {
    let mut pos = MAGIC.len() + 2;
    while pos + 5 <= data.len() {
        let chunk_type = data[pos];
        let len = u32::from_be_bytes(data[pos + 1..pos + 5].try_into().ok()?) as usize;
        if chunk_type == CHUNK_SIGNATURE {
            return Some(pos);
        }
        if chunk_type == CHUNK_CHECKSUM {
            return None;
        }
        pos = pos.checked_add(5 + len)?;
    }
    None
}

/// Two-pass signing, mirroring `spif.crypto.sign_document`: a dummy
/// 64-byte signature locks the document structure, the real signature
/// covers all bytes before the SIGNATURE chunk, then the document is
/// re-encoded with the real signature in place.
fn sign_document() -> Vec<u8> {
    let key = test_signing_key();
    let signer_id = pubkey_b64(&key.verifying_key());

    let mut doc = SPIFDocument {
        payload: vec![Node {
            id: "n1".to_string(),
            node_type: "fact".to_string(),
            value: Value::Text("conformance: valid signed artifact".to_string()),
            confidence: Distribution::certain("epistemic"),
            refs: vec![],
        }],
        provenance: Some(Provenance {
            source_model: "conformance-model".to_string(),
            timestamp_ms: TS0,
            temperature: 0.0,
            input_hash: String::new(),
            context_ref: String::new(),
            model_version: String::new(),
            attempt: 0,
            task_id: String::new(),
            risk_tier: String::new(),
            model_card: String::new(),
        }),
        semantic: None,
        trace: vec![],
        trace_method: "post-hoc".to_string(),
        alternatives: vec![],
        delta: None,
        signature: Some(Signature {
            algorithm: "ed25519".to_string(),
            signer: signer_id.clone(),
            signature: serde_bytes::ByteBuf::from(vec![0u8; 64]),
            key_id: String::new(),
        }),
        signatures: vec![],
        task_info: None,
        revocations: Vec::new(),
        timestamp_anchor: None,
    };

    let writer = SPIFWriter::new();
    let dummy = writer.encode(&doc).expect("encode dummy");
    let sig_offset = find_signature_chunk_offset(&dummy).expect("SIGNATURE chunk present");
    let body_to_sign = &dummy[..sig_offset];
    let signature = key.sign(body_to_sign);
    doc.signature = Some(Signature {
        algorithm: "ed25519".to_string(),
        signer: signer_id,
        signature: serde_bytes::ByteBuf::from(signature.to_bytes().to_vec()),
        key_id: String::new(),
    });
    writer.encode(&doc).expect("encode signed")
}

fn load_key_map(path: &str) -> HashMap<String, String> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read key map {path}: {e}");
        std::process::exit(2);
    });
    serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("cannot parse key map {path}: {e}");
        std::process::exit(2);
    })
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut artifact: Option<PathBuf> = None;
    let mut opts = VerifyOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--revocation-file" => {
                i += 1;
                opts.revocation_file = Some(PathBuf::from(&args[i]));
            }
            "--tsa-keys" => {
                i += 1;
                opts.tsa_keys = load_key_map(&args[i]);
            }
            "--known-keys" => {
                i += 1;
                opts.known_keys = load_key_map(&args[i]);
            }
            "--require-pq" => {
                opts.require_pq = true;
            }
            "--classical" => {
                opts.classical = true;
            }
            "--bundle" => {
                i += 1;
                match std::fs::read(&args[i]) {
                    Ok(bytes) => opts.bundle.push(bytes),
                    Err(e) => {
                        eprintln!("cannot read bundle file {}: {e}", args[i]);
                        return 2;
                    }
                }
            }
            other if artifact.is_none() => artifact = Some(PathBuf::from(other)),
            other => {
                eprintln!("unexpected argument: {other}");
                return 2;
            }
        }
        i += 1;
    }
    let path = match artifact {
        Some(p) => p,
        None => {
            eprintln!("usage: trust_conformance verify <artifact.spif> [options]");
            return 2;
        }
    };
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {}: {e}", path.display());
            return 2;
        }
    };
    let report = verify_artifact(&data, &opts);
    let out = serde_json::json!({
        "trust_status": report.trust_status,
        "signature_status": report.signature_status,
        "timestamp_status": report.timestamp_status,
        "forged_revocations": report.forged_revocations,
        "references": report.references.iter()
            .map(|r| serde_json::json!({"kind": r.kind, "status": r.status}))
            .collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string(&out).unwrap());
    0
}

/// JSON rendering of a CBOR value, mirroring how spif-py's report
/// dicts carry the same data (maps keep only text keys, tags unwrap,
/// byte strings become arrays of byte values).
fn value_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Integer(i) => {
            let v128: i128 = (*i).into();
            if let Ok(v) = i64::try_from(v128) {
                serde_json::json!(v)
            } else if let Ok(v) = u64::try_from(v128) {
                serde_json::json!(v)
            } else {
                serde_json::Value::String(v128.to_string())
            }
        }
        Value::Float(f) => number_to_json(*f),
        Value::Bytes(b) => {
            serde_json::Value::Array(b.iter().map(|x| serde_json::json!(x)).collect())
        }
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(value_to_json).collect())
        }
        Value::Map(pairs) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in pairs {
                if let Value::Text(ks) = k {
                    obj.insert(ks.clone(), value_to_json(val));
                }
            }
            serde_json::Value::Object(obj)
        }
        Value::Tag(_, inner) => value_to_json(inner),
        _ => serde_json::Value::Null,
    }
}

/// JSON rendering of an f64 report figure: integral values print as
/// integers, matching spif-py's scope findings, whose cost/ceiling
/// values keep the artifact's integer representation.
fn number_to_json(f: f64) -> serde_json::Value {
    const MAX_EXACT: f64 = 9_007_199_254_740_992.0; // 2^53
    if f.is_finite() && f.fract() == 0.0 && f.abs() <= MAX_EXACT {
        return serde_json::json!(f as i64);
    }
    serde_json::Number::from_f64(f)
        .map(serde_json::Value::Number)
        .unwrap_or(serde_json::Value::Null)
}

/// One §7.11.4 scope finding as the JSON object spif-py's report
/// carries: {kind, segment_id} plus cost/spend_ceiling for a
/// budget_exceeded finding or tools_used for a scope_exceeded one.
fn scope_finding_to_json(f: &spif_rust::provenance::ScopeFinding) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("kind".to_string(), serde_json::json!(f.kind));
    obj.insert(
        "segment_id".to_string(),
        f.segment_id
            .as_ref()
            .map(value_to_json)
            .unwrap_or(serde_json::Value::Null),
    );
    if let Some(cost) = f.cost {
        obj.insert("cost".to_string(), number_to_json(cost));
    }
    if let Some(ceiling) = f.spend_ceiling {
        obj.insert("spend_ceiling".to_string(), number_to_json(ceiling));
    }
    if f.kind == "scope_exceeded" {
        obj.insert(
            "tools_used".to_string(),
            serde_json::Value::Array(f.tools_used.iter().map(value_to_json).collect()),
        );
    }
    serde_json::Value::Object(obj)
}

fn load_string_list(value: &serde_json::Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn cmd_verify_chain(args: &[String]) -> i32 {
    let mut chain_paths: Vec<PathBuf> = Vec::new();
    let mut pins_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile-pins" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--profile-pins requires a path");
                    return 2;
                }
                pins_path = Some(PathBuf::from(&args[i]));
            }
            other => chain_paths.push(PathBuf::from(other)),
        }
        i += 1;
    }
    if chain_paths.is_empty() {
        eprintln!(
            "usage: trust_conformance verify-chain <event.spif> \
             [event.spif ...] [--profile-pins <pins.json>]"
        );
        return 2;
    }
    let (mut pinning_set, mut entry_pins) = (Vec::new(), Vec::new());
    let mut tsa_pins: Option<Vec<String>> = None;
    if let Some(path) = &pins_path {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("cannot read pins file {}: {e}", path.display());
                return 2;
            }
        };
        let pins: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("cannot parse pins file {}: {e}", path.display());
                return 2;
            }
        };
        pinning_set = load_string_list(&pins, "pinning_set");
        entry_pins = load_string_list(&pins, "entry_pins");
        if pins.get("tsa_pins").is_some() {
            tsa_pins = Some(load_string_list(&pins, "tsa_pins"));
        }
    }
    let mut events: Vec<Vec<u8>> = Vec::new();
    for path in &chain_paths {
        match std::fs::read(path) {
            Ok(bytes) => events.push(bytes),
            Err(e) => {
                eprintln!("cannot read {}: {e}", path.display());
                return 2;
            }
        }
    }
    let report = verify_chain(
        &events,
        &pinning_set,
        &entry_pins,
        &HashMap::new(),
        tsa_pins.as_deref(),
    );
    let out = serde_json::json!({
        "chain_status": report.chain_status,
        "anchors": report.anchors.iter().map(|anchor| {
            serde_json::json!({
                "event_index": anchor.event_index,
                "state": anchor.state,
                "authority": anchor.authority,
                "time_ms": anchor.time_ms,
            })
        }).collect::<Vec<_>>(),
        "links": report.links.iter().map(|link| {
            serde_json::json!({
                "kind": link.kind,
                "status": link.status,
                "attestation": link.attestation,
                "documents": link.documents.iter().map(|d| {
                    serde_json::json!({
                        "trust_status": d.trust_status,
                        "signature_status": d.signature_status,
                    })
                }).collect::<Vec<_>>(),
                "scope_findings": link.scope_findings.iter()
                    .map(scope_finding_to_json)
                    .collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string(&out).unwrap());
    0
}

fn cmd_verify_stream(args: &[String]) -> i32 {
    let mut artifact: Option<PathBuf> = None;
    let mut token: Option<String> = None;
    let mut prefix_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--token" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--token requires a value");
                    return 2;
                }
                token = Some(args[i].clone());
            }
            "--prefix-file" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--prefix-file requires a path");
                    return 2;
                }
                prefix_path = Some(PathBuf::from(&args[i]));
            }
            other => artifact = Some(PathBuf::from(other)),
        }
        i += 1;
    }
    let (Some(artifact), Some(token)) = (artifact, token) else {
        eprintln!(
            "usage: trust_conformance verify-stream <artifact.spif> \
             --token <token> [--prefix-file <prefix.bin>]"
        );
        return 2;
    };
    let data = match std::fs::read(&artifact) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {e}", artifact.display());
            return 2;
        }
    };
    let prefix = match &prefix_path {
        Some(p) => match std::fs::read(p) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("cannot read {}: {e}", p.display());
                return 2;
            }
        },
        None => None,
    };
    let all_false = || {
        println!(
            "{}",
            serde_json::json!({
                "resumed": false, "verified": false, "payload_value": null,
            })
        );
        0
    };
    // A token/prefix pair that does not bind is a legitimate verdict
    // (the wrong/truncated-prefix cases), reported in JSON exactly as
    // the Python adapter reports it — not a usage error.
    let mut reader = match &prefix {
        Some(bytes) => match SPIFStreamReader::with_resume(&token, bytes) {
            Ok(r) => r,
            Err(_) => return all_false(),
        },
        None => match SPIFStreamReader::with_resume_token(&token) {
            Ok(r) => r,
            Err(_) => return all_false(),
        },
    };
    let events = reader.feed(&data);
    let resumed = events
        .iter()
        .any(|e| matches!(e, StreamEvent::Resumed { .. }));
    let verified_doc = events.iter().find_map(|e| match e {
        StreamEvent::Verified { document } => Some(document),
        _ => None,
    });
    let payload_value = verified_doc.and_then(|doc| {
        doc.payload.first().and_then(|node| match &node.value {
            ciborium::value::Value::Text(s) => {
                Some(serde_json::Value::String(s.clone()))
            }
            _ => None,
        })
    });
    let out = serde_json::json!({
        "resumed": resumed,
        "verified": verified_doc.is_some(),
        "payload_value": payload_value,
    });
    println!("{}", serde_json::to_string(&out).unwrap());
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!(
            "usage: trust_conformance <verify|verify-chain|verify-stream|sign> ..."
        );
        std::process::exit(2);
    }
    match args[0].as_str() {
        "verify" => std::process::exit(cmd_verify(&args[1..])),
        "verify-chain" => std::process::exit(cmd_verify_chain(&args[1..])),
        "verify-stream" => std::process::exit(cmd_verify_stream(&args[1..])),
        "content-id" => {
            if args.len() != 2 {
                eprintln!("usage: trust_conformance content-id <artifact.spif>");
                std::process::exit(2);
            }
            let data = std::fs::read(&args[1]).unwrap_or_else(|e| {
                eprintln!("cannot read {}: {e}", args[1]);
                std::process::exit(2);
            });
            match content_id(&data) {
                Ok(cid) => println!("{cid}"),
                Err(e) => {
                    eprintln!("content_id failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "sign" => {
            if args.len() != 2 {
                eprintln!("usage: trust_conformance sign <out.spif>");
                std::process::exit(2);
            }
            let bytes = sign_document();
            if let Err(e) = std::fs::write(&args[1], &bytes) {
                eprintln!("cannot write {}: {e}", args[1]);
                std::process::exit(2);
            }
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
