//! Agent provenance profile (SPEC §7.11) — Rust parity for
//! `spif.provenance` in spif-py.
//!
//! A run record is a hash-chained sequence of signed events, one
//! event per SPIF document (the §7.9.6 carriage), chained by each
//! event's `prev` field naming the `artifact_digest` of the
//! preceding event document. [`verify_chain`] assesses the record
//! event by event and reports a per-link status for every delegation
//! and segment plus one aggregate chain status, using the §7.7
//! taxonomy and §7.10.2 aggregation precedence (INVALID >
//! UNVERIFIABLE > UNBOUND > VALID; REVOKED, when a document-level
//! revocation applies, ranks between INVALID and UNVERIFIABLE).
//! Per-document trust/signature fields come from the trust layer
//! ([`crate::trust::verify_artifact`]), with the consumer's entry
//! pins applied per document: a pin matching a document's signer
//! lifts that document's §7.10.2 binding cap, exactly as §7.11.6
//! specifies.
//!
//! Profile decisions where the draft amendment leaves the mechanics
//! to the implementation (mirroring spif-py):
//!
//! - The receipt is an event of type `delegation_receipt`.
//! - An event document that is UNSIGNED or whose record is malformed
//!   makes its link (and the chain) INVALID. A REVOKED document
//!   reports REVOKED at link level.
//! - Signer<->agent binding (§7.11.1, §7.11.6): an event's `agent`
//!   is the acting agent's signer id, so the event document's single
//!   signature entry must BE that signer (under the §7.9.1 identity
//!   rule). An event whose entry signer differs from its claimed
//!   `agent` is INVALID, however sound its cryptography. Delegation
//!   check 3 therefore tests the receipt's entry signer — "its
//!   signer is the certificate's delegate" (§7.11.6) — not the
//!   receipt's `agent` field.
//! - Certificate expiry is carried, not gated: §7.11.6 forbids
//!   gating any verdict in the section on a clock reading.
//! - Scope and budget are attestations (§7.11.4): a segment exceeding
//!   its delegation's budget or scope is reported in the link's
//!   `scope_findings` as evidence and NEVER changes the link's
//!   status.
//! - A foreign delegation link (delegate under a different org
//!   chain) whose delegate chain is named by no pin is UNVERIFIABLE
//!   — unless any component of the link is INVALID: the foreign
//!   override applies after the §7.10.2 worst-of aggregation over
//!   the link's components, so a check 2, 3, or 4 failure, or an
//!   INVALID certificate or receipt document, keeps the link
//!   INVALID. Only a link whose components are all non-INVALID is
//!   demoted to UNVERIFIABLE.
//!
//! - Checkpoint-seal time anchoring (§7.8) is reported per seal in
//!   the chain report's `anchors` — evidence on the same footing as
//!   `scope_findings`: an anchor state NEVER changes a link status
//!   or the chain status (§7.8: a failed or absent anchor is not a
//!   trust failure of the artifact; §7.11.6: no verdict in the
//!   section gates on a clock reading). States: `anchored`,
//!   `unanchored`, `anchor_invalid`, `unverified` — mirroring
//!   `spif.provenance` exactly.
//!
//! This module is verification-only: it exposes no issuance path at
//! all, so the §7.11.4 bound-only issuance rule has no surface here.

use crate::reader::SPIFReader;
use crate::trust::{
    artifact_digest, bound_signing_transcript, canonical_cbor, extract_timestamp,
    pq_available, scan_chunks, signer_matches_pin, verify_artifact,
    verify_ed25519, verify_ml_dsa_65, VerifyOptions, ALG_HYBRID,
    ALG_HYBRID_BOUND, ALG_ML_DSA_65,
};
use crate::types::{
    Signature, SPIFDocument, TimestampAnchor, Value, CHUNK_CHECKSUM,
    CHUNK_TIMESTAMP,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::VerifyingKey;
use std::collections::HashMap;

pub const PROFILE_NAME: &str = "spif-agent-provenance-v1";

const CLASSICAL: &str = "ed25519";

const EVENT_TYPES: &[&str] = &[
    "run_start",
    "model_segment_start",
    "model_segment_end",
    "delegation",
    "delegation_receipt",
    "tool_call",
    "tool_result",
    "approval",
    "checkpoint_seal",
    "run_end",
];

const RESERVED_FIELDS: &[&str] = &[
    "profile",
    "event_type",
    "event_id",
    "run_id",
    "timestamp_ms",
    "agent",
    "prev",
    "cert_chain",
    "payload_refs",
    "signer_id",
];

const HYBRID_SIGNATURE_LEN: usize = 3373;

// ---------------------------------------------------------------------------
// Small helpers mirroring spif-py's identity/key utilities
// ---------------------------------------------------------------------------

fn as_text(v: &Value) -> Option<&str> {
    match v {
        Value::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

fn map_get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter().find_map(|(k, v)| match k {
        Value::Text(t) if t == key => Some(v),
        _ => None,
    })
}

/// Python truthiness, for the `or`-defaulted fields of
/// `Certificate.from_dict` / `ProvenanceEvent.from_node`.
fn py_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Integer(i) => i128::from(i.clone()) != 0,
        Value::Float(f) => *f != 0.0,
        Value::Bytes(b) => !b.is_empty(),
        Value::Text(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Map(m) => !m.is_empty(),
        _ => true,
    }
}

fn b64_decode_or_none(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

/// The raw key material a signer id resolves to (self-describing
/// form, or caller-provisioned `known_keys`); None when nothing
/// usable resolves. Mirrors `spif.provenance._material_of`.
fn material_of(signer_id: &str, known_keys: &HashMap<String, String>) -> Option<Vec<u8>> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(mapped) = known_keys.get(signer_id) {
        candidates.push(mapped.as_str());
    }
    candidates.push(signer_id);
    for text in candidates {
        if let Some(raw) = b64_decode_or_none(text) {
            if raw.len() == 32 || raw.len() == 1952 || raw.len() == 1984 {
                return Some(raw);
            }
        }
    }
    None
}

/// Signer-id identity: exact string equality, or equality of the
/// resolved key material (the §7.9.1 identity rule). Mirrors
/// `spif.provenance._ids_match`.
fn ids_match(a: &str, b: &str, known_keys: &HashMap<String, String>) -> bool {
    if a == b {
        return true;
    }
    let ma = material_of(a, known_keys);
    let mb = material_of(b, known_keys);
    ma.is_some() && ma == mb
}

/// `_ids_match` where one side is a raw CBOR value (a certificate's
/// subject/issuer): value equality first, then the text identity
/// rule when both sides are text.
fn ids_match_value(a: &Value, b: &Value, known_keys: &HashMap<String, String>) -> bool {
    if a == b {
        return true;
    }
    match (as_text(a), as_text(b)) {
        (Some(x), Some(y)) => ids_match(x, y, known_keys),
        _ => false,
    }
}

fn set_matches(
    signer_id: &str,
    pins: &[String],
    known_keys: &HashMap<String, String>,
) -> bool {
    pins.iter().any(|pin| ids_match(signer_id, pin, known_keys))
}

/// Resolve an entry's key material to (ed25519_pk, ml_dsa_pk),
/// mirroring `spif.pq_hybrid.resolve_signer_keys` candidate order and
/// fall-through exactly.
fn resolve_signer_keys_py(
    algorithm: &str,
    signer: &str,
    known_keys: &HashMap<String, String>,
) -> Option<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(mapped) = known_keys.get(signer) {
        candidates.push(mapped.as_str());
    }
    candidates.push(signer);
    for text in candidates {
        let raw = match b64_decode_or_none(text) {
            Some(r) => r,
            None => continue,
        };
        if algorithm == ALG_HYBRID || algorithm == ALG_HYBRID_BOUND {
            if raw.len() == 1984 {
                return Some((Some(raw[..32].to_vec()), Some(raw[32..].to_vec())));
            }
            if raw.len() == 32 {
                return Some((Some(raw), None));
            }
        } else if algorithm == ALG_ML_DSA_65 {
            if raw.len() == 1952 {
                return Some((None, Some(raw)));
            }
        }
    }
    None
}

/// True iff BOTH components of a hybrid signature verify. Mirrors
/// `spif.pq_hybrid.hybrid_verify_message` (including its weak-key
/// rejection, via the trust layer's `verify_ed25519`).
fn hybrid_verify_message(
    ed_public: &[u8],
    ml_public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    if signature.len() != HYBRID_SIGNATURE_LEN {
        return false;
    }
    if !pq_available() {
        return false;
    }
    let key_bytes: [u8; 32] = match ed_public.try_into() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let key = match VerifyingKey::from_bytes(&key_bytes) {
        Ok(k) => k,
        Err(_) => return false,
    };
    if !verify_ed25519(&key, &signature[..64], message) {
        return false;
    }
    verify_ml_dsa_65(ml_public, &signature[64..], message)
}

// ---------------------------------------------------------------------------
// Certificates (§7.11.2)
// ---------------------------------------------------------------------------

/// A §7.11.2 certificate: binds a subject signer id to a scope
/// statement, budget, and expiry, signed by its issuer. Field values
/// are kept as decoded CBOR so the signing bytes re-encode exactly
/// as spif-py's `Certificate.signing_bytes` does.
#[derive(Debug, Clone, PartialEq)]
pub struct Certificate {
    pub subject: Value,
    pub issuer: Value,
    /// The SUBJECT's signing algorithm.
    pub algorithm: Value,
    /// The ISSUER's signing algorithm.
    pub issuer_algorithm: Value,
    pub scope: Value,
    pub budget: Value,
    pub expires_ms: Value,
    pub signature: Vec<u8>,
}

impl Certificate {
    /// Mirrors `Certificate.from_dict`: malformed shapes are an
    /// error (which makes the carrying event malformed).
    pub fn from_value(v: &Value) -> Result<Certificate, ()> {
        let map = match v {
            Value::Map(m) => m,
            _ => return Err(()),
        };
        let signature = match map_get(map, "signature") {
            None => Vec::new(),
            Some(Value::Bytes(b)) => b.clone(),
            Some(_) => return Err(()),
        };
        let or_empty_map = |key: &str| -> Value {
            match map_get(map, key) {
                Some(val) if py_truthy(val) => val.clone(),
                _ => Value::Map(Vec::new()),
            }
        };
        let expires_ms = match map_get(map, "expires_ms") {
            Some(val) if py_truthy(val) => val.clone(),
            _ => Value::Integer(0.into()),
        };
        Ok(Certificate {
            subject: map_get(map, "subject").cloned().ok_or(())?,
            issuer: map_get(map, "issuer").cloned().ok_or(())?,
            algorithm: map_get(map, "algorithm").cloned().ok_or(())?,
            issuer_algorithm: map_get(map, "issuer_algorithm").cloned().ok_or(())?,
            scope: or_empty_map("scope"),
            budget: or_empty_map("budget"),
            expires_ms,
            signature,
        })
    }

    /// The canonical CBOR of the certificate map without the
    /// signature — the bytes the issuer's signature covers.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let map = Value::Map(vec![
            (Value::Text("subject".to_string()), self.subject.clone()),
            (Value::Text("issuer".to_string()), self.issuer.clone()),
            (Value::Text("algorithm".to_string()), self.algorithm.clone()),
            (
                Value::Text("issuer_algorithm".to_string()),
                self.issuer_algorithm.clone(),
            ),
            (Value::Text("scope".to_string()), self.scope.clone()),
            (Value::Text("budget".to_string()), self.budget.clone()),
            (
                Value::Text("expires_ms".to_string()),
                self.expires_ms.clone(),
            ),
        ]);
        canonical_cbor(&map)
    }

    fn issuer_text(&self) -> &str {
        as_text(&self.issuer).unwrap_or("")
    }
}

/// Assess one certificate's issuer signature:
/// "valid" | "invalid" | "unverifiable" | "unbound".
///
/// The unbound hybrid construction caps at "unbound" unless a
/// consumer entry pin matches the issuer (§7.10.2, applied to
/// certificate signatures by §7.11.4's signing-construction rule).
/// Mirrors `spif.provenance.verify_certificate`.
pub fn verify_certificate(
    cert: &Certificate,
    entry_pins: &[String],
    known_keys: &HashMap<String, String>,
) -> &'static str {
    let body = cert.signing_bytes();
    match as_text(&cert.issuer_algorithm) {
        Some(CLASSICAL) => {
            let material = match as_text(&cert.issuer) {
                Some(issuer) => material_of(issuer, known_keys),
                None => None,
            };
            let material = match material {
                Some(m) if m.len() == 32 => m,
                _ => return "unverifiable",
            };
            let key_bytes: [u8; 32] = match material.as_slice().try_into() {
                Ok(b) => b,
                Err(_) => return "unverifiable",
            };
            let key = match VerifyingKey::from_bytes(&key_bytes) {
                Ok(k) => k,
                Err(_) => return "invalid",
            };
            if verify_ed25519(&key, &cert.signature, &body) {
                "valid"
            } else {
                "invalid"
            }
        }
        Some(ALG_HYBRID) | Some(ALG_HYBRID_BOUND) => {
            let algorithm = as_text(&cert.issuer_algorithm).unwrap();
            let keys = match as_text(&cert.issuer) {
                Some(issuer) => resolve_signer_keys_py(algorithm, issuer, known_keys),
                None => None,
            };
            let (ed_pk, ml_pk) = match keys {
                Some((Some(e), Some(m))) => (e, m),
                _ => return "unverifiable",
            };
            let message = if algorithm == ALG_HYBRID_BOUND {
                bound_signing_transcript(&ed_pk, &ml_pk, &body)
            } else {
                body
            };
            if !hybrid_verify_message(&ed_pk, &ml_pk, &message, &cert.signature) {
                return "invalid";
            }
            if algorithm == ALG_HYBRID
                && !set_matches(cert.issuer_text(), entry_pins, known_keys)
            {
                return "unbound";
            }
            "valid"
        }
        _ => "unverifiable",
    }
}

// ---------------------------------------------------------------------------
// Events (§7.11.1)
// ---------------------------------------------------------------------------

/// One §7.11.1 event record, extracted from its document. `fields`
/// holds the node's non-reserved entries, as decoded CBOR.
#[derive(Debug, Clone, PartialEq)]
pub struct ProvenanceEvent {
    pub event_type: String,
    pub run_id: String,
    pub agent: String,
    pub prev: Option<Value>,
    pub cert_chain: Vec<Certificate>,
    pub fields: Vec<(Value, Value)>,
}

impl ProvenanceEvent {
    pub fn field(&self, key: &str) -> Option<&Value> {
        map_get(&self.fields, key)
    }
}

/// Extract the single provenance event from a SPIF document.
/// Mirrors `spif.provenance.event_from_document` +
/// `ProvenanceEvent.from_node` (including its validation).
pub fn event_from_document(doc: &SPIFDocument) -> Result<ProvenanceEvent, ()> {
    if doc.payload.len() != 1 {
        return Err(());
    }
    let node = &doc.payload[0];
    if node.node_type != "concept" {
        return Err(());
    }
    let map = match &node.value {
        Value::Map(m) => m,
        _ => return Err(()),
    };
    if map_get(map, "profile") != Some(&Value::Text(PROFILE_NAME.to_string())) {
        return Err(());
    }
    let req_text = |key: &str| -> Result<String, ()> {
        match map_get(map, key) {
            Some(Value::Text(s)) if !s.is_empty() => Ok(s.clone()),
            _ => Err(()),
        }
    };
    let event_type = req_text("event_type")?;
    if !EVENT_TYPES.contains(&event_type.as_str()) {
        return Err(());
    }
    let event_id = req_text("event_id")?;
    let run_id = req_text("run_id")?;
    let agent = req_text("agent")?;
    match map_get(map, "timestamp_ms") {
        Some(Value::Integer(i)) if i128::from(i.clone()) >= 0 => {}
        _ => return Err(()),
    }
    if event_id != node.id {
        return Err(());
    }
    let cert_chain = match map_get(map, "cert_chain") {
        None => Vec::new(),
        Some(v) if !py_truthy(v) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(Certificate::from_value)
            .collect::<Result<Vec<_>, ()>>()?,
        Some(_) => return Err(()),
    };
    // Python's `list(...)` over payload_refs raises TypeError only
    // for non-iterables; the value is never used in verification.
    match map_get(map, "payload_refs") {
        Some(Value::Integer(_)) | Some(Value::Float(_)) => return Err(()),
        _ => {}
    }
    let prev = match map_get(map, "prev") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.clone()),
    };
    let fields = map
        .iter()
        .filter(|(k, _)| {
            !matches!(k, Value::Text(t) if RESERVED_FIELDS.contains(&t.as_str())
                || t == "profile")
        })
        .cloned()
        .collect();
    Ok(ProvenanceEvent {
        event_type,
        run_id,
        agent,
        prev,
        cert_chain,
        fields,
    })
}

// ---------------------------------------------------------------------------
// Verification (§7.11.6)
// ---------------------------------------------------------------------------

/// The §7.11.6 per-link report for one delegation or segment.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkReport {
    /// "delegation" | "segment"
    pub kind: String,
    /// §7.7 taxonomy status of the link.
    pub status: String,
    /// Chain index of the link's defining event.
    pub event_index: usize,
    /// Per underlying document, in chain order.
    pub documents: Vec<DocumentStatus>,
    pub reasons: Vec<String>,
    /// Segments: the recorded attestation level, verbatim.
    pub attestation: Option<String>,
    /// §7.11.4 evidence: scope/budget exceedances. Findings NEVER
    /// change the link's status.
    pub scope_findings: Vec<ScopeFinding>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DocumentStatus {
    pub trust_status: String,
    pub signature_status: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScopeFinding {
    /// "budget_exceeded" | "scope_exceeded"
    pub kind: String,
    pub segment_id: Option<Value>,
    pub cost: Option<f64>,
    pub spend_ceiling: Option<f64>,
    pub tools_used: Vec<Value>,
}

/// The §7.11.6 anchor report for one checkpoint_seal event: the
/// seal's §7.8 TIMESTAMP anchor state, with the TSA identity and
/// asserted time recorded as reported in the chunk. Mirrors
/// `spif.provenance.AnchorReport`.
#[derive(Debug, Clone, PartialEq)]
pub struct AnchorReport {
    /// Chain index of the checkpoint_seal.
    pub event_index: usize,
    /// "anchored" | "unanchored" | "anchor_invalid" | "unverified"
    pub state: String,
    /// The TSA authority, as reported.
    pub authority: Option<String>,
    /// The TSA-asserted time, as reported.
    pub time_ms: Option<u64>,
}

/// The §7.11.6 chain report: per-link statuses + one aggregate.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainReport {
    pub chain_status: String,
    pub links: Vec<LinkReport>,
    /// Per checkpoint_seal, in chain order (§7.11.6 anchor reporting).
    pub anchors: Vec<AnchorReport>,
    /// No run_end: a finding, not a failure.
    pub incomplete: bool,
    pub errors: Vec<String>,
}

/// §7.10.2 aggregation precedence (§7.11.6), worst last. REVOKED
/// sits between INVALID and UNVERIFIABLE: a revocation retracts a
/// document that would otherwise report VALID or UNBOUND (§7.10.2),
/// so it must outrank the cap but not a cryptographic failure.
fn precedence(status: &str) -> i32 {
    match status {
        "VALID" => 0,
        "UNBOUND" => 1,
        "UNVERIFIABLE" => 2,
        "REVOKED" => 3,
        "INVALID" => 4,
        _ => 4,
    }
}

fn worst(statuses: &[&str]) -> String {
    statuses
        .iter()
        .max_by_key(|s| precedence(s))
        .unwrap_or(&"VALID")
        .to_string()
}

/// (trust_status, signature_status) for one event document, from the
/// trust layer, with the consumer pin matching THIS document's
/// signer applied as its entry pin (lifting the §7.10.2 cap for
/// that document only, per §7.11.6). Mirrors
/// `spif.provenance._doc_assessment`.
/// The signer id of a document's single signature entry, or None
/// when the document does not carry exactly one entry (unsigned, or
/// a multi-entry document — the profile's carriage is one event,
/// one signer). Mirrors `spif.provenance._entry_signer`.
fn entry_signer(doc: Option<&SPIFDocument>) -> Option<String> {
    let doc = doc?;
    if !doc.signatures.is_empty() {
        return None;
    }
    match &doc.signature {
        Some(sig) if !sig.signer.is_empty() => Some(sig.signer.clone()),
        _ => None,
    }
}

fn doc_assessment(
    data: &[u8],
    doc: Option<&SPIFDocument>,
    entry_pins: &[String],
    known_keys: &HashMap<String, String>,
) -> (String, String) {
    let doc = match doc {
        None => return ("INVALID".to_string(), "invalid".to_string()),
        Some(d) => d,
    };
    let sig: &Signature = match &doc.signature {
        None => return ("UNSIGNED".to_string(), "unsigned".to_string()),
        Some(s) => s,
    };
    let mut pin: Option<String> = None;
    for candidate in entry_pins {
        if signer_matches_pin(&sig.algorithm, &sig.signer, candidate, known_keys) {
            pin = Some(candidate.clone());
            break;
        }
    }
    let mut opts = VerifyOptions {
        known_keys: known_keys.clone(),
        ..VerifyOptions::default()
    };
    opts.expected_signer = pin;
    let report = verify_artifact(data, &opts);
    (report.trust_status, report.signature_status)
}

/// Map a document trust status onto the link-status axis. An
/// UNSIGNED event document is INVALID at link level; REVOKED stays
/// REVOKED.
fn link_status_from_doc(trust_status: &str) -> String {
    if trust_status == "UNSIGNED" {
        "INVALID".to_string()
    } else {
        trust_status.to_string()
    }
}

fn map_cert_status(status: &str) -> String {
    match status {
        "valid" => "VALID".to_string(),
        "unbound" => "UNBOUND".to_string(),
        "unverifiable" => "UNVERIFIABLE".to_string(),
        _ => "INVALID".to_string(),
    }
}

/// Assess an event signer's §7.11.2 cert chain: every certificate
/// signature verifies, subjects link to issuers, and the chain
/// terminates at a signer the consumer's pinning set names (the root
/// principal, or the agent itself pinned directly).
///
/// Returns (status, root_signer_id) with status in the lowercase
/// certificate vocabulary. Mirrors `spif.provenance._walk_cert_chain`.
fn walk_cert_chain(
    event: &ProvenanceEvent,
    pinning_set: &[String],
    entry_pins: &[String],
    known_keys: &HashMap<String, String>,
) -> (String, String) {
    let chain = &event.cert_chain;
    if chain.is_empty() {
        return if set_matches(&event.agent, pinning_set, known_keys) {
            ("valid".to_string(), event.agent.clone())
        } else {
            ("unverifiable".to_string(), event.agent.clone())
        };
    }
    let root = chain[chain.len() - 1].issuer_text().to_string();
    if !ids_match_value(&chain[0].subject, &Value::Text(event.agent.clone()), known_keys) {
        return ("invalid".to_string(), root);
    }
    let mut status = "valid";
    for (i, cert) in chain.iter().enumerate() {
        let cert_status = verify_certificate(cert, entry_pins, known_keys);
        if cert_status == "invalid" {
            return ("invalid".to_string(), root);
        }
        if cert_status == "unverifiable" {
            status = "unverifiable";
        } else if cert_status == "unbound" && status == "valid" {
            status = "unbound";
        }
        if i + 1 < chain.len()
            && !ids_match_value(&chain[i + 1].subject, &cert.issuer, known_keys)
        {
            return ("invalid".to_string(), root);
        }
    }
    let terminated = set_matches(&root, pinning_set, known_keys)
        || set_matches(&event.agent, pinning_set, known_keys);
    if !terminated {
        return ("unverifiable".to_string(), root);
    }
    (status.to_string(), root)
}

/// The delegate signer id a delegation event binds, as text (""
/// when absent or not a map) — the `str(...)` extraction of
/// spif-py's delegation handling.
fn delegate_signer_of(event: &ProvenanceEvent) -> String {
    match event.field("delegate") {
        Some(Value::Map(m)) => match map_get(m, "signer") {
            Some(Value::Text(s)) => s.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

fn field_text(event: &ProvenanceEvent, key: &str) -> Option<String> {
    match event.field(key) {
        Some(Value::Text(s)) => Some(s.clone()),
        _ => None,
    }
}

/// A field's model-identity triple (provider, model_id,
/// model_version), each entry the raw value or None — the dict
/// spif-py builds for check 4's comparison.
fn model_triple(get: impl Fn(&str) -> Option<Value>) -> [Option<Value>; 3] {
    [
        get("provider"),
        get("model_id"),
        get("model_version"),
    ]
}

fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Integer(i) => Some(i128::from(i.clone()) as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

struct ChainCtx<'a> {
    parsed: &'a [Option<ProvenanceEvent>],
    authority: &'a HashMap<usize, (String, String)>,
    known_keys: &'a HashMap<String, String>,
    signer_bound: &'a [bool],
}

impl<'a> ChainCtx<'a> {
    /// Check 1's authority half for the delegation at index `i`:
    /// the delegator's cert chain, or the delegation that certified
    /// the delegator (authority derived from an earlier link).
    /// Returns (status, root). Mirrors `cert_side_status`.
    fn cert_side_status(&self, i: usize) -> (String, Option<String>) {
        let event = self.parsed[i].as_ref().expect("parsed event");
        if !event.cert_chain.is_empty() {
            let (status, root) = self.authority[&i].clone();
            return (status, Some(root));
        }
        for j in 0..i {
            if let Some(other) = &self.parsed[j] {
                if other.event_type == "delegation"
                    && self.signer_bound[j]
                    && ids_match(&delegate_signer_of(other), &event.agent, self.known_keys)
                {
                    return self.cert_side_status(j);
                }
            }
        }
        ("unverifiable".to_string(), None)
    }
}

/// The §6.13 countersigned body: canonical CBOR of
/// {"artifact_digest": <hex>, "time_ms": <uint64>} — the same body
/// the trust layer signs and checks.
fn anchor_token_body(digest: &str, time_ms: u64) -> Vec<u8> {
    let map = Value::Map(vec![
        (
            Value::Text("artifact_digest".to_string()),
            Value::Text(digest.to_string()),
        ),
        (
            Value::Text("time_ms".to_string()),
            Value::Integer(time_ms.into()),
        ),
    ]);
    canonical_cbor(&map)
}

/// Whether the artifact physically carries a TIMESTAMP chunk
/// (regardless of whether its payload parses) — the distinction
/// between `unanchored` (absent) and `anchor_invalid` (present but
/// malformed). Mirrors `spif.provenance._timestamp_chunk_present`.
fn timestamp_chunk_present(data: &[u8]) -> bool {
    for (chunk_type, _, _) in scan_chunks(data) {
        if chunk_type == CHUNK_CHECKSUM {
            break;
        }
        if chunk_type == CHUNK_TIMESTAMP {
            return true;
        }
    }
    false
}

/// (state, authority, time_ms) for one checkpoint_seal document's
/// §7.8 anchor, per §7.11.6's anchor reporting. `digest` is the
/// seal's artifact_digest — the digest the countersignature must
/// bind. Evidence only: the result never feeds a link or chain
/// status. Mirrors `spif.provenance._assess_anchor`.
fn assess_anchor(
    data: &[u8],
    digest: &str,
    tsa_pins: Option<&[String]>,
    known_keys: &HashMap<String, String>,
) -> (String, Option<String>, Option<u64>) {
    if !timestamp_chunk_present(data) {
        return ("unanchored".to_string(), None, None);
    }
    let anchor: TimestampAnchor = match extract_timestamp(data) {
        Some(a) => a,
        // Present but malformed or ambiguous: the recorded anchor
        // is broken.
        None => return ("anchor_invalid".to_string(), None, None),
    };
    let authority = anchor.authority.clone();
    let time_ms = anchor.time_ms;
    let material = STANDARD
        .decode(&authority)
        .ok()
        .filter(|m| m.len() == 32);
    let key = match &material {
        Some(m) => {
            let arr: [u8; 32] = m.as_slice().try_into().expect("32-byte key");
            match VerifyingKey::from_bytes(&arr) {
                Ok(k) => k,
                Err(_) => {
                    return (
                        "unverified".to_string(),
                        Some(authority),
                        Some(time_ms),
                    )
                }
            }
        }
        // Not a self-describing authority (§6.13): the
        // countersignature cannot be checked at all — §7.8's
        // `unverified`, carried into the profile.
        None => {
            return (
                "unverified".to_string(),
                Some(authority),
                Some(time_ms),
            )
        }
    };
    if !verify_ed25519(&key, &anchor.token, &anchor_token_body(digest, time_ms)) {
        return (
            "anchor_invalid".to_string(),
            Some(authority),
            Some(time_ms),
        );
    }
    if let Some(pins) = tsa_pins {
        if !set_matches(&authority, pins, known_keys) {
            // Cryptographically sound, but from a TSA this consumer
            // has not pinned: reported distinctly, never `anchored`.
            return (
                "unverified".to_string(),
                Some(authority),
                Some(time_ms),
            );
        }
    }
    ("anchored".to_string(), Some(authority), Some(time_ms))
}

/// Verify a §7.11 run record (a list of event artifact bytes, in
/// chain order) and report per-link statuses plus the aggregate
/// chain status. Mirrors `spif.provenance.verify_chain`.
///
/// `pinning_set` is the consumer's §7.11.2 acceptance rule: the
/// principals and agents whose chains it accepts. `entry_pins` are
/// the §7.10.2 signer pins, applied per document (a pin matching a
/// document's signer lifts that document's binding cap). The trust
/// gate is the §7.9.2 default (the PQ-required policy), as in
/// spif-py's default. `tsa_pins`, when supplied, are the consumer's
/// pinned TSA authorities for §7.11.6 anchor reporting (evidence
/// only — anchor states never affect any status).
pub fn verify_chain(
    events: &[Vec<u8>],
    pinning_set: &[String],
    entry_pins: &[String],
    known_keys: &HashMap<String, String>,
    tsa_pins: Option<&[String]>,
) -> ChainReport {
    let mut errors: Vec<String> = Vec::new();
    let mut links: Vec<LinkReport> = Vec::new();

    // --- Parse and assess every event document -------------------------
    let mut parsed: Vec<Option<ProvenanceEvent>> = Vec::new();
    let mut docs: Vec<Option<SPIFDocument>> = Vec::new();
    let mut doc_status: Vec<(String, String)> = Vec::new();
    let mut digests: Vec<String> = Vec::new();
    for (i, data) in events.iter().enumerate() {
        digests.push(artifact_digest(data));
        let doc = match SPIFReader::new().read(data) {
            Ok(d) => Some(d),
            Err(e) => {
                errors.push(format!("event {i}: undecodable document ({e})"));
                None
            }
        };
        let event = match &doc {
            None => None,
            Some(d) => match event_from_document(d) {
                Ok(ev) => Some(ev),
                Err(()) => {
                    errors.push(format!("event {i}: malformed provenance event"));
                    None
                }
            },
        };
        doc_status.push(doc_assessment(
            data,
            doc.as_ref(),
            entry_pins,
            known_keys,
        ));
        parsed.push(event);
        docs.push(doc);
    }

    // --- Signer<->agent binding (§7.11.1, §7.11.6) ----------------------
    // Every identity comparison below reads payload fields (above
    // all `agent`); a payload field is attacker-controlled until it
    // is bound to the key that actually signed the document.
    let signer_bound: Vec<bool> = parsed
        .iter()
        .enumerate()
        .map(|(i, event)| {
            let entry = entry_signer(docs[i].as_ref());
            match (event, entry) {
                (Some(ev), Some(signer)) => {
                    ids_match(&ev.agent, &signer, known_keys)
                }
                _ => false,
            }
        })
        .collect();

    let event_status = |i: usize| -> String {
        match &parsed[i] {
            None => "INVALID".to_string(),
            Some(_) => {
                if !signer_bound[i] {
                    "INVALID".to_string()
                } else {
                    link_status_from_doc(&doc_status[i].0)
                }
            }
        }
    };

    // --- Checkpoint-seal anchors (§7.11.6 Time: evidence only) ----------
    let mut anchors: Vec<AnchorReport> = Vec::new();
    for (i, event) in parsed.iter().enumerate() {
        if let Some(event) = event {
            if event.event_type == "checkpoint_seal" {
                let (state, authority, time_ms) =
                    assess_anchor(&events[i], &digests[i], tsa_pins, known_keys);
                anchors.push(AnchorReport {
                    event_index: i,
                    state,
                    authority,
                    time_ms,
                });
            }
        }
    }

    // --- Chain continuity (§7.11.6) ------------------------------------
    let mut chain_broken = false;
    if events.is_empty() {
        errors.push("empty chain".to_string());
        chain_broken = true;
    }
    for (i, event) in parsed.iter().enumerate() {
        let event = match event {
            None => {
                chain_broken = true;
                continue;
            }
            Some(e) => e,
        };
        if i == 0 {
            if event.event_type != "run_start" || event.prev.is_some() {
                errors.push(
                    "event 0: chain must open with run_start carrying no prev"
                        .to_string(),
                );
                chain_broken = true;
            }
        } else {
            if event.prev != Some(Value::Text(digests[i - 1].clone())) {
                errors.push(
                    format!(
                        "event {i}: prev does not name the preceding \
                         event's artifact_digest (gap or reordering)"
                    ),
                );
                chain_broken = true;
            }
            if let Some(first) = &parsed[0] {
                if event.run_id != first.run_id {
                    errors.push(format!("event {i}: run_id changes mid-chain"));
                    chain_broken = true;
                }
            }
        }
        if event.event_type == "checkpoint_seal"
            && event.field("covers").cloned() != event.prev
        {
            errors.push(format!(
                "event {i}: checkpoint_seal does not cover the chain \
                 head at its position"
            ));
            chain_broken = true;
        }
    }

    let incomplete = !parsed
        .iter()
        .any(|e| matches!(e, Some(ev) if ev.event_type == "run_end"));

    // --- Authority contexts ----------------------------------------------
    let mut authority: HashMap<usize, (String, String)> = HashMap::new();
    for (i, event) in parsed.iter().enumerate() {
        if let Some(event) = event {
            if !event.cert_chain.is_empty() {
                authority.insert(
                    i,
                    walk_cert_chain(event, pinning_set, entry_pins, known_keys),
                );
            }
        }
    }

    let ctx = ChainCtx {
        parsed: &parsed,
        authority: &authority,
        known_keys,
        signer_bound: &signer_bound,
    };

    // --- Delegation links --------------------------------------------------
    let mut delegation_links: HashMap<usize, LinkReport> = HashMap::new();
    let mut first_segment_of: HashMap<usize, usize> = HashMap::new();
    for (i, event) in parsed.iter().enumerate() {
        let event = match event {
            Some(e) if e.event_type == "delegation" => e,
            _ => continue,
        };
        let cert_digest = digests[i].clone();
        let mut reasons: Vec<String> = Vec::new();
        let mut components: Vec<String> = Vec::new();
        let (cert_trust, cert_sig) = doc_status[i].clone();
        components.push(link_status_from_doc(&cert_trust));
        if cert_trust == "INVALID" || cert_trust == "UNSIGNED" {
            reasons.push("certificate document does not verify".to_string());
        }
        if !signer_bound[i] {
            components.push("INVALID".to_string());
            reasons.push(
                "binding: certificate signer is not the delegation \
                 event's agent"
                    .to_string(),
            );
        }
        let delegate_signer = delegate_signer_of(event);
        let task_digest: Value = event
            .field("task_state_digest")
            .cloned()
            .unwrap_or_else(|| Value::Text(String::new()));
        let delegate_model = event.field("delegate_model").cloned();

        // Check 1 (authority half).
        let (auth_status, root) = ctx.cert_side_status(i);
        components.push(map_cert_status(&auth_status));
        if auth_status == "invalid" {
            reasons.push("certificate cert chain does not verify".to_string());
        }

        let authority_field = event.field("authority").cloned();
        let org_root: Value = match &authority_field {
            Some(Value::Map(m)) => match map_get(m, "org") {
                Some(v) => v.clone(),
                None => root.clone().map(Value::Text).unwrap_or(Value::Null),
            },
            _ => root.clone().map(Value::Text).unwrap_or(Value::Null),
        };
        let delegate_org: Value = match &authority_field {
            Some(Value::Map(m)) => match map_get(m, "delegate_org") {
                Some(v) => v.clone(),
                None => org_root.clone(),
            },
            _ => org_root.clone(),
        };
        let foreign = !ids_match_value(&delegate_org, &org_root, known_keys);
        let foreign_unpinned = foreign
            && !match as_text(&delegate_org) {
                Some(t) => set_matches(t, pinning_set, known_keys),
                None => false,
            };

        // Receipt: the first later receipt event naming this delegation.
        let mut receipt_idx: Option<usize> = None;
        for j in (i + 1)..parsed.len() {
            if let Some(other) = &parsed[j] {
                if other.event_type == "delegation_receipt"
                    && other.field("delegation_digest")
                        == Some(&Value::Text(cert_digest.clone()))
                {
                    receipt_idx = Some(j);
                    break;
                }
            }
        }

        let mut documents = vec![DocumentStatus {
            trust_status: cert_trust.clone(),
            signature_status: cert_sig.clone(),
        }];
        match receipt_idx {
            None => {
                components.push("INVALID".to_string());
                reasons.push("check 2: no receipt for this delegation".to_string());
            }
            Some(r_idx) => {
                let receipt = parsed[r_idx].as_ref().expect("parsed receipt");
                let (r_trust, r_sig) = doc_status[r_idx].clone();
                documents.push(DocumentStatus {
                    trust_status: r_trust.clone(),
                    signature_status: r_sig.clone(),
                });
                components.push(link_status_from_doc(&r_trust));
                if !signer_bound[r_idx] {
                    components.push("INVALID".to_string());
                    reasons.push(
                        "binding: receipt signer is not the receipt \
                         event's agent"
                            .to_string(),
                    );
                }
                // Check 2.
                if receipt.field("task_state_digest") != Some(&task_digest) {
                    components.push("INVALID".to_string());
                    reasons.push(
                        "check 2: receipt task_state_digest does not \
                         equal the certificate's"
                            .to_string(),
                    );
                }
                // Check 3: §7.11.6 as written — "its signer is the
                // certificate's delegate": the receipt document's
                // signature-entry signer, not its `agent` field.
                let receipt_signer = entry_signer(docs[r_idx].as_ref());
                let check3_ok = receipt_signer
                    .as_deref()
                    .map(|s| ids_match(s, &delegate_signer, known_keys))
                    .unwrap_or(false);
                if !check3_ok {
                    components.push("INVALID".to_string());
                    reasons.push(
                        "check 3: receipt signer is not the \
                         certificate's delegate"
                            .to_string(),
                    );
                }
            }
        }

        // First segment attributed to the delegate under this delegation.
        let mut segment_idx: Option<usize> = None;
        for j in (i + 1)..parsed.len() {
            if let Some(other) = &parsed[j] {
                if other.event_type == "model_segment_start"
                    && other.field("authorized_by")
                        == Some(&Value::Text(cert_digest.clone()))
                {
                    segment_idx = Some(j);
                    break;
                }
            }
        }
        if let Some(s_idx) = segment_idx {
            first_segment_of.insert(i, s_idx);
            let segment = parsed[s_idx].as_ref().expect("parsed segment");
            // Check 4.
            if segment.field("task_state_digest") != Some(&task_digest) {
                components.push("INVALID".to_string());
                reasons.push(
                    "check 4: first segment's task_state_digest does \
                     not equal the certificate's"
                        .to_string(),
                );
            }
            let seg_model = model_triple(|k| segment.field(k).cloned());
            let cert_model = model_triple(|k| match &delegate_model {
                Some(Value::Map(m)) => map_get(m, k).cloned(),
                _ => None,
            });
            if seg_model != cert_model {
                components.push("INVALID".to_string());
                reasons.push(
                    "check 4: first segment's model identity differs \
                     from the certificate's delegate_model"
                        .to_string(),
                );
            }
        }

        let mut status = worst(&components.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        if foreign_unpinned && status != "INVALID" {
            // §7.11.6: an unpinned foreign chain cannot be checked to
            // a verdict — UNVERIFIABLE, not INVALID. The override
            // applies after the worst-of aggregation, so any INVALID
            // component (a check failure, or an INVALID certificate
            // or receipt document) keeps the link INVALID.
            status = "UNVERIFIABLE".to_string();
            reasons.push(
                "foreign delegation chain is named by no consumer pin".to_string(),
            );
        }

        // Scope/budget evidence (attestations: findings, never failures).
        let findings = scope_findings(event, &cert_digest, &parsed);

        let link = LinkReport {
            kind: "delegation".to_string(),
            status,
            event_index: i,
            documents,
            reasons,
            attestation: None,
            scope_findings: findings,
        };
        delegation_links.insert(i, link.clone());
        links.push(link);
    }

    // --- Segment links ------------------------------------------------------
    let mut segment_link_events: Vec<usize> = Vec::new();
    for (i, event) in parsed.iter().enumerate() {
        let event = match event {
            Some(e) if e.event_type == "model_segment_start" => e,
            _ => continue,
        };
        let mut reasons: Vec<String> = Vec::new();
        let mut status = event_status(i);
        let authorized_by = event.field("authorized_by").cloned();
        let mut authorizing: Option<usize> = None;
        for (j, digest) in digests.iter().enumerate() {
            if authorized_by.as_ref() == Some(&Value::Text(digest.clone())) {
                authorizing = Some(j);
                break;
            }
        }
        if let Some(a_idx) = authorizing {
            if let Some(auth_event) = &parsed[a_idx] {
                if auth_event.event_type == "delegation" {
                    let entry = entry_signer(docs[i].as_ref());
                    let seg_signer_ok = entry
                        .as_deref()
                        .map(|s| {
                            ids_match(
                                s,
                                &delegate_signer_of(auth_event),
                                known_keys,
                            )
                        })
                        .unwrap_or(false);
                    if !seg_signer_ok {
                        status = "INVALID".to_string();
                        reasons.push(
                            "segment signer is not the authorizing \
                             delegation's delegate"
                                .to_string(),
                        );
                    } else if delegation_links[&a_idx].status == "UNVERIFIABLE" {
                        // The segment's authority chain itself cannot
                        // be checked to a verdict (§7.11.6 cross-org
                        // rule).
                        status = worst(&[&status, "UNVERIFIABLE"]);
                        reasons.push(
                            "authorizing delegation is UNVERIFIABLE".to_string(),
                        );
                    }
                } else if auth_event.event_type == "run_start" && !event.cert_chain.is_empty()
                {
                    let (auth_status, _) = authority
                        .get(&i)
                        .cloned()
                        .unwrap_or_else(|| ("unverifiable".to_string(), String::new()));
                    let mapped = map_cert_status(&auth_status);
                    status = worst(&[&status, &mapped]);
                }
            }
        }
        // Check 4 failures land on the segment link too (§7.11.6
        // model claims: the segment does not match its handoff).
        for (d_idx, s_idx) in &first_segment_of {
            if *s_idx == i {
                let d_event = parsed[*d_idx].as_ref().expect("parsed delegation");
                let d_digest: Value = d_event
                    .field("task_state_digest")
                    .cloned()
                    .unwrap_or_else(|| Value::Text(String::new()));
                if event.field("task_state_digest") != Some(&d_digest) {
                    status = "INVALID".to_string();
                    reasons.push(
                        "check 4: segment task_state_digest does not \
                         match its authorizing delegation"
                            .to_string(),
                    );
                }
                let d_model = d_event.field("delegate_model").cloned();
                let model_differs = ["provider", "model_id", "model_version"]
                    .iter()
                    .any(|k| {
                        let cert_v = match &d_model {
                            Some(Value::Map(m)) => map_get(m, k).cloned(),
                            _ => None,
                        };
                        event.field(k).cloned() != cert_v
                    });
                if model_differs {
                    status = "INVALID".to_string();
                    reasons.push(
                        "check 4: segment model identity differs from \
                         its authorizing delegation"
                            .to_string(),
                    );
                }
            }
        }
        let (trust, sig) = doc_status[i].clone();
        let link = LinkReport {
            kind: "segment".to_string(),
            status,
            event_index: i,
            documents: vec![DocumentStatus {
                trust_status: trust,
                signature_status: sig,
            }],
            reasons,
            attestation: field_text(event, "attestation"),
            scope_findings: Vec::new(),
        };
        segment_link_events.push(i);
        links.push(link);
    }

    links.sort_by_key(|link| link.event_index);

    // --- Aggregate (§7.11.6 / §7.10.2 precedence) ---------------------------
    let mut aggregate = "VALID".to_string();
    for link in &links {
        aggregate = worst(&[&aggregate, &link.status]);
    }
    let link_events: std::collections::HashSet<usize> =
        links.iter().map(|l| l.event_index).collect();
    for i in 0..parsed.len() {
        if !link_events.contains(&i) {
            let s = event_status(i);
            aggregate = worst(&[&aggregate, &s]);
        }
    }
    if chain_broken {
        aggregate = "INVALID".to_string();
    }

    ChainReport {
        chain_status: aggregate,
        links,
        anchors,
        incomplete,
        errors,
    }
}

/// Scope/budget exceedance evidence for one delegation's segments
/// (§7.11.4): a segment whose closing records a cost above the
/// delegation's spend ceiling, or tools beyond its granted scope.
/// Findings are evidence only — they never change a status.
/// Mirrors the findings loop of spif-py's delegation assessment.
fn scope_findings(
    event: &ProvenanceEvent,
    cert_digest: &str,
    parsed: &[Option<ProvenanceEvent>],
) -> Vec<ScopeFinding> {
    let mut findings = Vec::new();
    let ceiling: Option<f64> = match event.field("budget") {
        Some(Value::Map(m)) => map_get(m, "spend_ceiling").and_then(as_f64),
        _ => None,
    };
    let ceiling_raw: Option<Value> = match event.field("budget") {
        Some(Value::Map(m)) => map_get(m, "spend_ceiling").cloned(),
        _ => None,
    };
    let allowed_tools: Option<Vec<Value>> = match event.field("scope") {
        Some(Value::Map(m)) => match map_get(m, "tools") {
            Some(Value::Array(items)) => Some(items.clone()),
            _ => None,
        },
        _ => None,
    };
    for other in parsed.iter().flatten() {
        if other.event_type != "model_segment_start"
            || other.field("authorized_by")
                != Some(&Value::Text(cert_digest.to_string()))
        {
            continue;
        }
        let seg_id = other.field("segment_id").cloned();
        for end in parsed.iter().flatten() {
            if end.event_type != "model_segment_end"
                || end.field("segment_id").cloned() != seg_id
            {
                continue;
            }
            if let (Some(ceiling), Some(cost)) =
                (ceiling, end.field("cost").and_then(as_f64))
            {
                if cost > ceiling {
                    findings.push(ScopeFinding {
                        kind: "budget_exceeded".to_string(),
                        segment_id: seg_id.clone(),
                        cost: Some(cost),
                        spend_ceiling: ceiling_raw
                            .as_ref()
                            .and_then(as_f64),
                        tools_used: Vec::new(),
                    });
                }
            }
            if let (Some(allowed), Some(Value::Array(used))) =
                (&allowed_tools, end.field("tools_used"))
            {
                let extra: Vec<Value> = used
                    .iter()
                    .filter(|t| !allowed.contains(t))
                    .cloned()
                    .collect();
                if !extra.is_empty() {
                    findings.push(ScopeFinding {
                        kind: "scope_exceeded".to_string(),
                        segment_id: seg_id.clone(),
                        cost: None,
                        spend_ceiling: None,
                        tools_used: extra,
                    });
                }
            }
        }
    }
    findings
}
