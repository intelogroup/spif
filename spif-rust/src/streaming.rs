//! SPIF Streaming (SSPIF) — incremental delivery for Rust.
//!
//! See the Python `spif.streaming` module for the full protocol description.
//!
//! ## Writer
//!
//! ```ignore
//! use spif_rust::streaming::SPIFStreamWriter;
//! use spif_rust::types::*;
//!
//! let mut writer = SPIFStreamWriter::new();
//! let header = writer.open(None).unwrap();              // send header bytes
//! let tok = writer.partial_text("hello", "main").unwrap(); // send each token
//! let tail = writer.commit(&my_doc).unwrap();           // send PAYLOAD + CHECKSUM
//! ```
//!
//! ## Reader
//!
//! ```ignore
//! use spif_rust::streaming::{SPIFStreamReader, StreamEvent};
//!
//! let mut reader = SPIFStreamReader::new();
//! for chunk in incoming_bytes {
//!     for event in reader.feed(chunk) {
//!         match event {
//!             StreamEvent::PartialText { text, .. } => print!("{text}"),
//!             StreamEvent::Verified { document }    => println!("\ndone: {document:?}"),
//!             StreamEvent::Error(e)                 => eprintln!("error: {e}"),
//!             _ => {}
//!         }
//!     }
//! }
//! ```

use crate::incremental_dag::IncrementalDagChecker;
use crate::reader::{resume_chain_checksum, SPIFReader};
use crate::types::*;
use crate::writer::SPIFWriter;
use anyhow::{anyhow, Result};
use byteorder::{BigEndian, WriteBytesExt};
use ciborium::ser::into_writer;
use sha2::{Digest, Sha256};
use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use std::collections::HashMap;

pub const CHUNK_PARTIAL_TEXT: u8 = 0x10;
pub const CHUNK_STREAM_META: u8 = 0x11;
/// Announces a TraceStep's id + deps as soon as it's known, ahead of the
/// full PAYLOAD chunk, so the reader can cycle-check incrementally.
///
/// Wire id 0x13 (was 0x12 before 1.5.1): 0x12 is STREAM_RESUME in the spec
/// (§10.3), and a resumed Python stream would have been misparsed here.
pub const CHUNK_PARTIAL_STEP: u8 = 0x13;
/// Resume point for a dropped stream: `{seq, body_hash}` (SPEC §10.3).
pub const CHUNK_STREAM_RESUME: u8 = 0x12;
pub const FLAG_STREAMING: u8 = 0b10000000;

/// Caps on untrusted PARTIAL_STEP input. The incremental checker is
/// correct but not free on adversarial input — a step with a huge dep
/// list, or a stream with unbounded step count, still costs real CPU/RSS
/// per insert (see the dense-DAG benchmark in
/// examples/incremental_cycle_bench.rs, which is quadratic by construction
/// once fan-in gets large). These bounds turn "attacker sends a pathological
/// stream" into an immediate rejection instead of unbounded resource use.
pub const MAX_STREAM_STEPS: usize = 1_000_000;
pub const MAX_DEPS_PER_STEP: usize = 10_000;

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// An event emitted by [`SPIFStreamReader`] as bytes arrive.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum StreamEvent {
    /// Magic bytes and header were valid; the stream is a SPIF document.
    Opened,
    /// One text fragment (token) received from a PARTIAL_TEXT chunk.
    PartialText {
        node_id: String,
        text: String,
        seq: u32,
    },
    /// A STREAM_RESUME chunk was accepted; the stream continues from `seq`.
    Resumed { seq: u32, resume_token: String },
    /// A TraceStep's id + deps arrived and passed the incremental cycle check.
    StepAccepted { id: String },
    /// The full document has been verified (checksum matched).
    Verified { document: Box<SPIFDocument> },
    /// An unrecoverable error occurred; the stream is done.
    Error(String),
}

// ---------------------------------------------------------------------------
// Resume token helpers (SPEC §10.4)
// ---------------------------------------------------------------------------

/// Encode `seq` + `body_hash` as a base64url resume token (48 chars).
pub fn make_resume_token(seq: u32, body_hash: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(36);
    raw.extend_from_slice(&seq.to_be_bytes());
    raw.extend_from_slice(body_hash);
    URL_SAFE.encode(raw)
}

/// Decode a resume token back to `(seq, body_hash)`.
pub fn parse_resume_token(token: &str) -> Result<(u32, [u8; 32])> {
    let raw = URL_SAFE
        .decode(token)
        .map_err(|e| anyhow!("Invalid resume token (base64 error): {e}"))?;
    if raw.len() != 36 {
        return Err(anyhow!(
            "Invalid resume token length: expected 36 bytes (4 seq + 32 hash), got {}",
            raw.len()
        ));
    }
    let seq = u32::from_be_bytes(raw[..4].try_into().unwrap());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&raw[4..]);
    Ok((seq, hash))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True only when SHA-256 of `prefix_bytes` equals the body hash in `token`.
/// A malformed token returns false — a predicate, not a parser.
pub fn verify_resume_token(token: &str, prefix_bytes: &[u8]) -> bool {
    match parse_resume_token(token) {
        Ok((_, h)) => ct_eq(&Sha256::digest(prefix_bytes), &h),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// Produces a streaming SPIF byte sequence piece by piece.
///
/// The resulting byte stream is a valid SPIF document readable by any
/// [`SPIFReader`] — it just skips the unknown `PARTIAL_TEXT` chunks.
pub struct SPIFStreamWriter {
    body: Vec<u8>,
    seq: u32,
    opened: bool,
    committed: bool,
    /// Set by `with_resume`: (confirmed seq, confirmed body hash).
    resume: Option<(u32, [u8; 32])>,
    /// Set by `with_resume`: the original stream's prefix bytes, whose
    /// SHA-256 the token's body hash was verified against at
    /// construction. The commit checksum chains over these bytes.
    resume_prefix_bytes: Option<Vec<u8>>,
}

impl Default for SPIFStreamWriter {
    fn default() -> Self {
        Self {
            body: Vec::new(),
            seq: 0,
            opened: false,
            committed: false,
            resume: None,
            resume_prefix_bytes: None,
        }
    }
}

impl SPIFStreamWriter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resume a dropped stream from the consumer's `token` and the
    /// original stream's `prefix_bytes`. `open()` then emits a
    /// STREAM_RESUME chunk, `partial_text()` skips seqs below the
    /// confirmed seq, and the CHECKSUM is chained to the prefix BYTES
    /// under the §10.5 step-5 framed construction
    /// (`resume_chain_checksum`), so only a reader holding those bytes
    /// verifies it. The prefix bytes are REQUIRED (SPEC §10.5 step 3):
    /// a resume token is an identifier, not a capability, and there is
    /// no token-only resume. Construction fails unless the SHA-256 of
    /// `prefix_bytes` equals the token's hash.
    pub fn with_resume(token: &str, prefix_bytes: &[u8]) -> Result<Self> {
        let (seq, hash) = parse_resume_token(token)?;
        if !ct_eq(&Sha256::digest(prefix_bytes), &hash) {
            return Err(anyhow!(
                "resume_prefix_bytes do not hash to the resume token's body_hash — \
                 refusing to resume from an unverified prefix"
            ));
        }
        Ok(Self {
            resume: Some((seq, hash)),
            resume_prefix_bytes: Some(prefix_bytes.to_vec()),
            ..Self::default()
        })
    }

    /// Token for the current position (call after `open()`, before `commit()`).
    pub fn resume_token(&self) -> Result<String> {
        self.require_open()?;
        let hash: [u8; 32] = Sha256::digest(&self.body).into();
        Ok(make_resume_token(self.seq, &hash))
    }

    /// Emit the stream header.  Must be called exactly once.
    pub fn open(&mut self, provenance: Option<&Provenance>) -> Result<Vec<u8>> {
        if self.opened {
            return Err(anyhow!("SPIFStreamWriter::open() called twice"));
        }
        self.opened = true;

        let mut flags = FLAG_STREAMING;
        if provenance.is_some() {
            flags |= FLAG_PROVENANCE;
        }

        let ts = provenance.map(|p| p.timestamp_ms).unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        });

        let mut parts: Vec<Vec<u8>> = vec![MAGIC.to_vec(), vec![FORMAT_VERSION, flags]];

        // HEADER chunk
        let mut header_map = std::collections::BTreeMap::new();
        header_map.insert("version", Value::Integer(FORMAT_VERSION.into()));
        header_map.insert("flags", Value::Integer(flags.into()));
        header_map.insert("created_ms", Value::Integer(ts.into()));
        parts.push(Self::cbor_chunk(CHUNK_HEADER, &header_map)?);

        // PROVENANCE chunk
        if let Some(p) = provenance {
            parts.push(Self::cbor_chunk(CHUNK_PROVENANCE, p)?);
        }

        if let Some((seq, hash)) = self.resume {
            let mut map = std::collections::BTreeMap::new();
            map.insert("seq", Value::Integer(seq.into()));
            map.insert("body_hash", Value::Bytes(hash.to_vec()));
            parts.push(Self::cbor_chunk(CHUNK_STREAM_RESUME, &map)?);
        }

        let data: Vec<u8> = parts.into_iter().flatten().collect();
        self.body.extend_from_slice(&data);
        Ok(data)
    }

    /// Emit a PARTIAL_TEXT chunk for one text fragment.
    pub fn partial_text(&mut self, text: &str, node_id: &str) -> Result<Vec<u8>> {
        self.require_open()?;
        let seq = self.seq;
        self.seq += 1;
        // Resume fast-forward: already confirmed by the consumer, not re-sent.
        if let Some((floor, _)) = self.resume {
            if seq < floor {
                return Ok(Vec::new());
            }
        }

        let mut map = std::collections::BTreeMap::new();
        map.insert("node_id", Value::Text(node_id.to_string()));
        map.insert("seq", Value::Integer(seq.into()));
        map.insert("text", Value::Text(text.to_string()));

        let chunk = Self::cbor_chunk(CHUNK_PARTIAL_TEXT, &map)?;
        self.body.extend_from_slice(&chunk);
        Ok(chunk)
    }

    /// Emit a PARTIAL_STEP chunk announcing a TraceStep's id + deps ahead of
    /// the full PAYLOAD, so the reader can cycle-check it immediately.
    pub fn partial_step(&mut self, id: &str, deps: &[String]) -> Result<Vec<u8>> {
        self.require_open()?;
        let mut map = std::collections::BTreeMap::new();
        map.insert("id", Value::Text(id.to_string()));
        map.insert(
            "deps",
            Value::Array(deps.iter().cloned().map(Value::Text).collect()),
        );
        let chunk = Self::cbor_chunk(CHUNK_PARTIAL_STEP, &map)?;
        self.body.extend_from_slice(&chunk);
        Ok(chunk)
    }

    /// Finalize the stream: emit PAYLOAD + remaining chunks + CHECKSUM.
    pub fn commit(&mut self, doc: &SPIFDocument) -> Result<Vec<u8>> {
        self.require_open()?;
        if self.committed {
            return Err(anyhow!("SPIFStreamWriter::commit() called twice"));
        }
        self.committed = true;

        // Encode the document body chunks (everything after magic+header)
        // by reusing SPIFWriter, then stripping its first 10 + HEADER_CHUNK bytes.
        // It's simpler and safer to re-use the writer for the tail.
        let full_bytes = SPIFWriter::new().encode(doc)?;

        // The SPIFWriter output is:
        //   MAGIC(9) + VERSION+FLAGS(2) + HEADER_CHUNK + ... + CHECKSUM
        // We want everything from PAYLOAD onwards (not the checksum — we compute our own).
        // Find where PAYLOAD chunk starts and the body ends (before writer's checksum).
        let tail_bytes = extract_tail_from_spif_bytes(&full_bytes)?;

        self.body.extend_from_slice(&tail_bytes);

        // Compute checksum over our accumulated body. On a resumed
        // stream the checksum is chained to the original stream's
        // prefix BYTES under the §10.5 step-5 framed construction.
        let checksum = match &self.resume_prefix_bytes {
            Some(prefix) => resume_chain_checksum(prefix, &self.body),
            None => Sha256::digest(&self.body).into(),
        };
        let mut checksum_chunk = Vec::new();
        checksum_chunk.push(CHUNK_CHECKSUM);
        checksum_chunk.write_u32::<BigEndian>(checksum.len() as u32)?;
        checksum_chunk.extend_from_slice(&checksum);

        let mut result = tail_bytes;
        result.extend_from_slice(&checksum_chunk);
        Ok(result)
    }

    fn require_open(&self) -> Result<()> {
        if !self.opened {
            return Err(anyhow!("Call open() before writing chunks"));
        }
        if self.committed {
            return Err(anyhow!("Stream already committed"));
        }
        Ok(())
    }

    fn cbor_chunk<T: serde::Serialize>(chunk_type: u8, data: &T) -> Result<Vec<u8>> {
        // Deterministic encoding, as in the writer: round-trip through
        // a Value so map keys land in bytewise order (wire 0x03).
        let mut raw = Vec::new();
        into_writer(data, &mut raw)?;
        let value: Value = ciborium::de::from_reader(&raw[..])?;
        let payload = crate::trust::canonical_cbor(&value);
        let mut chunk = Vec::new();
        chunk.push(chunk_type);
        chunk.write_u32::<BigEndian>(payload.len() as u32)?;
        chunk.extend_from_slice(&payload);
        Ok(chunk)
    }
}

/// Extract the payload-through-body bytes from a SPIFWriter output,
/// stopping before the final CHECKSUM chunk.
fn extract_tail_from_spif_bytes(data: &[u8]) -> Result<Vec<u8>> {
    // Skip: MAGIC(9) + VERSION+FLAGS(2) = 11 bytes preamble,
    // then HEADER chunk (type=0x00).
    let mut pos = MAGIC.len() + 2;

    // Skip the HEADER chunk
    if pos + 5 > data.len() {
        return Err(anyhow!("SPIF data too short to contain HEADER chunk"));
    }
    let first_chunk_type = data[pos];
    if first_chunk_type != CHUNK_HEADER {
        return Err(anyhow!(
            "Expected HEADER chunk first, got 0x{:02x}",
            first_chunk_type
        ));
    }
    let first_chunk_len = u32::from_be_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
    pos += 5 + first_chunk_len;

    // Skip optional PROVENANCE chunk if present (written by SPIFWriter when provenance exists)
    if pos + 5 <= data.len() && data[pos] == CHUNK_PROVENANCE {
        let len = u32::from_be_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        pos += 5 + len;
    }

    // From `pos` to just before the final CHECKSUM chunk is our tail.
    // The CHECKSUM chunk (0xFF) is the last chunk — find it from the end.
    let checksum_start = find_checksum_chunk_start(data)?;
    if checksum_start <= pos {
        return Err(anyhow!(
            "No payload chunks found between header and checksum"
        ));
    }

    Ok(data[pos..checksum_start].to_vec())
}

fn find_checksum_chunk_start(data: &[u8]) -> Result<usize> {
    let mut pos = MAGIC.len() + 2;
    while pos + 5 <= data.len() {
        let ct = data[pos];
        let len = u32::from_be_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if ct == CHUNK_CHECKSUM {
            return Ok(pos);
        }
        pos += 5 + len;
    }
    Err(anyhow!("No CHECKSUM chunk found in SPIF bytes"))
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

/// Incremental SPIF stream reader.  Feed bytes as they arrive; receive events.
pub struct SPIFStreamReader {
    buf: Vec<u8>,
    pos: usize,
    state: ReaderState,
    require_signature: bool,
    dag: IncrementalDagChecker,
    step_count: usize,
    /// Highest PARTIAL_TEXT seq accepted per node (stream discipline:
    /// seq must strictly increase per node — replay/reorder fails closed).
    last_seq: HashMap<String, u32>,
    /// Live-emitted partial text per node, reconciled against the
    /// verified payload before `Verified` is emitted.
    partial_text: HashMap<String, String>,
    /// The consumer's stored resume token, if any: a STREAM_RESUME chunk is
    /// honoured only when its (seq, body_hash) matches this exactly.
    expected_resume: Option<(u32, [u8; 32])>,
    /// The prefix bytes the consumer's token covers, if held: the
    /// resumed stream's chained CHECKSUM is computed from these bytes.
    /// A reader holding a token but no prefix bytes fails the stream
    /// at the STREAM_RESUME chunk — a token alone verifies nothing
    /// (SPEC §10.5 step 6).
    resume_prefix_bytes: Option<Vec<u8>>,
    allow_unbound_resume: bool,
    resumed: bool,
    resume_body_hash: Option<[u8; 32]>,
    emitted_partial: bool,
    seq_floor: u32,
}

#[derive(PartialEq)]
enum ReaderState {
    Header,
    Chunks,
    Done,
}

impl Default for SPIFStreamReader {
    fn default() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            state: ReaderState::Header,
            require_signature: false,
            dag: IncrementalDagChecker::new(),
            step_count: 0,
            last_seq: HashMap::new(),
            partial_text: HashMap::new(),
            expected_resume: None,
            resume_prefix_bytes: None,
            allow_unbound_resume: false,
            resumed: false,
            resume_body_hash: None,
            emitted_partial: false,
            seq_floor: 0,
        }
    }
}

impl SPIFStreamReader {
    /// Reader bound to the consumer's stored resume `token` only: a
    /// STREAM_RESUME chunk must match it exactly, but without the
    /// prefix bytes the resumed stream can never verify — the reader
    /// fails it at the STREAM_RESUME chunk (SPEC §10.5 step 6). Prefer
    /// `with_resume` whenever the consumer retained the bytes.
    pub fn with_resume_token(token: &str) -> Result<Self> {
        Ok(Self {
            expected_resume: Some(parse_resume_token(token)?),
            ..Self::default()
        })
    }

    /// Reader bound to the consumer's stored resume `token` AND the
    /// `prefix_bytes` it covers: a STREAM_RESUME chunk must match the
    /// token exactly, and the resumed stream's chained CHECKSUM is
    /// verified against these bytes. Construction fails unless the
    /// SHA-256 of `prefix_bytes` equals the token's body hash.
    pub fn with_resume(token: &str, prefix_bytes: &[u8]) -> Result<Self> {
        let parsed = parse_resume_token(token)?;
        if !ct_eq(&Sha256::digest(prefix_bytes), &parsed.1) {
            return Err(anyhow!(
                "resume_prefix_bytes do not hash to the resume token's body_hash — \
                 refusing to bind to an unverified prefix"
            ));
        }
        Ok(Self {
            expected_resume: Some(parsed),
            resume_prefix_bytes: Some(prefix_bytes.to_vec()),
            ..Self::default()
        })
    }

    /// Legacy opt-in: parse a STREAM_RESUME chunk without a stored
    /// token, trusting the chunk's own claim for placement/seq
    /// discipline. Off by default. Parse-level only: without prefix
    /// bytes a resumed stream can never reach `Verified` — the
    /// CHECKSUM step fails closed.
    pub fn allow_unbound_resume(mut self, allow: bool) -> Self {
        self.allow_unbound_resume = allow;
        self
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Create a stream reader that rejects unsigned documents.
    pub fn strict() -> Self {
        Self {
            require_signature: true,
            ..Self::default()
        }
    }

    /// Feed bytes.  Returns any events emitted during this call.
    pub fn feed(&mut self, data: &[u8]) -> Vec<StreamEvent> {
        if self.state == ReaderState::Done {
            return vec![];
        }
        self.buf.extend_from_slice(data);
        let mut events = Vec::new();
        self.pump(&mut events);
        events
    }

    /// True once a `Verified` or `Error` event has been emitted.
    pub fn is_done(&self) -> bool {
        self.state == ReaderState::Done
    }

    fn pump(&mut self, events: &mut Vec<StreamEvent>) {
        if self.state == ReaderState::Header {
            if self.buf.len() < MAGIC.len() + 2 {
                return;
            }
            if &self.buf[..MAGIC.len()] != MAGIC {
                events.push(StreamEvent::Error(format!(
                    "Invalid magic bytes: {}",
                    hex::encode(&self.buf[..MAGIC.len()])
                )));
                self.state = ReaderState::Done;
                return;
            }
            self.pos = MAGIC.len() + 2;
            self.state = ReaderState::Chunks;
            events.push(StreamEvent::Opened);
        }

        while self.state == ReaderState::Chunks {
            if self.pos + 5 > self.buf.len() {
                return;
            }
            let chunk_type = self.buf[self.pos];
            let chunk_len =
                u32::from_be_bytes(self.buf[self.pos + 1..self.pos + 5].try_into().unwrap())
                    as usize;
            let payload_start = self.pos + 5;
            let payload_end = payload_start + chunk_len;

            if payload_end > self.buf.len() {
                return; // wait for more data
            }

            let payload = self.buf[payload_start..payload_end].to_vec();
            let advance_to = payload_end;
            self.dispatch(chunk_type, &payload, advance_to, events);
            self.pos = advance_to;
        }
    }

    /// Strictly decode a PARTIAL_TEXT payload, mirroring the Python
    /// reader's field contract: `node_id`/`text` (if present) must be
    /// text and `seq` (if present) must be an integer in `u32` range.
    /// Anything else is rejected rather than silently defaulted or
    /// coerced (a negative seq used to become 0 via `unwrap_or(0)`),
    /// since this is untrusted input crossing a trust boundary.
    /// Absent fields keep the protocol defaults: node "main", text "",
    /// seq 0.
    fn parse_partial_text(
        &self,
        payload: &[u8],
    ) -> std::result::Result<(String, String, u32), String> {
        crate::reader::assert_cbor_form(payload, "PARTIAL_TEXT", false, false)
            .map_err(|e| format!("Malformed PARTIAL_TEXT chunk: {e}"))?;
        let value: ciborium::value::Value = ciborium::de::from_reader(payload)
            .map_err(|e| format!("Malformed PARTIAL_TEXT chunk: {e}"))?;
        let ciborium::value::Value::Map(fields) = value else {
            return Err("PARTIAL_TEXT chunk is not a CBOR map".to_string());
        };

        let mut node_id: Option<String> = None;
        let mut text: Option<String> = None;
        let mut seq: Option<u32> = None;
        for (k, v) in &fields {
            let ciborium::value::Value::Text(key) = k else {
                continue;
            };
            match key.as_str() {
                "node_id" => match v {
                    ciborium::value::Value::Text(s) => node_id = Some(s.clone()),
                    _ => {
                        return Err(format!(
                            "PARTIAL_TEXT node_id must be a str, got {v:?}"
                        ))
                    }
                },
                "text" => match v {
                    ciborium::value::Value::Text(s) => text = Some(s.clone()),
                    _ => {
                        return Err(format!(
                            "PARTIAL_TEXT text must be a str, got {v:?}"
                        ))
                    }
                },
                "seq" => match v {
                    ciborium::value::Value::Integer(n) => {
                        let n_i128: i128 = (*n).into();
                        seq = Some(u32::try_from(*n).map_err(|_| {
                            format!("PARTIAL_TEXT seq must be an int, got {n_i128}")
                        })?);
                    }
                    _ => {
                        return Err(format!(
                            "PARTIAL_TEXT seq must be an int, got {v:?}"
                        ))
                    }
                },
                _ => {}
            }
        }

        Ok((
            node_id.unwrap_or_else(|| "main".to_string()),
            text.unwrap_or_default(),
            seq.unwrap_or(0),
        ))
    }

    /// Reconcile the partial text emitted live with the verified payload,
    /// mirroring the Python reader: for each node, the concatenation of
    /// its emitted partials must equal the node's payload value. Returns
    /// an error string when the live layer and the verified document
    /// diverge, else None. Streams that emitted no partials are
    /// unaffected. On a resumed stream the concatenation must be a suffix
    /// of the payload value.
    fn partial_binding_error(&self, doc: &SPIFDocument) -> Option<String> {
        if self.partial_text.is_empty() {
            return None;
        }
        for (node_id, streamed) in &self.partial_text {
            let Some(node) = doc.payload.iter().find(|n| &n.id == node_id) else {
                return Some(format!(
                    "partial_text was emitted for node '{node_id}', which is \
                     absent from the verified payload"
                ));
            };
            let Value::Text(value) = &node.value else {
                return Some(format!(
                    "partial_text was emitted for node '{node_id}', whose \
                     verified payload value is not a string"
                ));
            };
            if self.resumed {
                // Only the post-resume partials are visible to this reader;
                // the earlier stream delivered the prefix.
                if !value.ends_with(streamed.as_str()) {
                    return Some(format!(
                        "resumed partial_text for node '{node_id}' is not a \
                         suffix of the verified payload value"
                    ));
                }
            } else if streamed != value {
                return Some(format!(
                    "partial_text for node '{node_id}' does not match the \
                     verified payload value"
                ));
            }
        }
        None
    }

    /// Strictly decode a PARTIAL_STEP payload: `id` must be present text,
    /// `deps` (if present) must be an array of text entries. Anything else
    /// is rejected rather than silently defaulted, since this is untrusted
    /// input crossing a trust boundary.
    fn parse_partial_step(&self, payload: &[u8]) -> std::result::Result<(String, Vec<String>), String> {
        crate::reader::assert_cbor_form(payload, "PARTIAL_STEP", false, false)
            .map_err(|e| format!("Malformed PARTIAL_STEP chunk: {e}"))?;
        let value: ciborium::value::Value = ciborium::de::from_reader(payload)
            .map_err(|e| format!("Malformed PARTIAL_STEP chunk: {e}"))?;
        let ciborium::value::Value::Map(fields) = value else {
            return Err("PARTIAL_STEP chunk is not a CBOR map".to_string());
        };

        let mut id: Option<String> = None;
        let mut deps: Vec<String> = Vec::new();
        for (k, v) in &fields {
            let ciborium::value::Value::Text(key) = k else {
                continue;
            };
            match key.as_str() {
                "id" => match v {
                    ciborium::value::Value::Text(s) => id = Some(s.clone()),
                    _ => return Err("PARTIAL_STEP 'id' must be text".to_string()),
                },
                "deps" => match v {
                    ciborium::value::Value::Array(arr) => {
                        for d in arr {
                            match d {
                                ciborium::value::Value::Text(s) => deps.push(s.clone()),
                                _ => {
                                    return Err(
                                        "PARTIAL_STEP 'deps' entries must all be text".to_string(),
                                    )
                                }
                            }
                        }
                    }
                    _ => return Err("PARTIAL_STEP 'deps' must be an array".to_string()),
                },
                _ => {}
            }
        }

        let id = id.ok_or_else(|| "PARTIAL_STEP chunk missing 'id'".to_string())?;
        Ok((id, deps))
    }

    /// Strictly decode and bind a STREAM_RESUME chunk (SPIF-RESUME-TYPE-001):
    /// `seq` is an integer in u32 range, `body_hash` exactly 32 bytes, no
    /// coercion; honoured at most once, only before any partial_text.
    fn handle_resume(&mut self, payload: &[u8], events: &mut Vec<StreamEvent>) {
        let mut fail = |this: &mut Self, msg: String| {
            events.push(StreamEvent::Error(msg));
            this.state = ReaderState::Done;
        };
        if let Err(e) =
            crate::reader::assert_cbor_form(payload, "STREAM_RESUME", false, false)
        {
            return fail(self, format!("Malformed STREAM_RESUME chunk: {e}"));
        }
        let value: ciborium::value::Value = match ciborium::de::from_reader(payload) {
            Ok(v) => v,
            Err(e) => return fail(self, format!("Malformed STREAM_RESUME chunk: {e}")),
        };
        let ciborium::value::Value::Map(fields) = value else {
            return fail(self, "Malformed STREAM_RESUME chunk: not a CBOR map".to_string());
        };
        let mut seq: u32 = 0;
        let mut raw_hash: Option<Vec<u8>> = None;
        for (k, v) in &fields {
            let ciborium::value::Value::Text(key) = k else { continue };
            match (key.as_str(), v) {
                ("seq", ciborium::value::Value::Integer(n)) => match u32::try_from(*n) {
                    Ok(n) => seq = n,
                    Err(_) => {
                        let n: i128 = (*n).into();
                        return fail(self, format!("STREAM_RESUME seq must be an int, got {n}"));
                    }
                },
                ("seq", other) => {
                    return fail(self, format!("STREAM_RESUME seq must be an int, got {other:?}"))
                }
                ("body_hash", ciborium::value::Value::Bytes(b)) => raw_hash = Some(b.clone()),
                ("body_hash", other) => {
                    return fail(
                        self,
                        format!("STREAM_RESUME body_hash must be bytes, got {other:?}"),
                    )
                }
                _ => {}
            }
        }
        let raw_hash = raw_hash.unwrap_or_default();
        let Ok(body_hash) = <[u8; 32]>::try_from(raw_hash.as_slice()) else {
            return fail(
                self,
                format!("STREAM_RESUME body_hash must be 32 bytes, got {}", raw_hash.len()),
            );
        };
        if self.resumed {
            return fail(self, "STREAM_RESUME received after this stream already resumed".into());
        }
        if self.emitted_partial {
            return fail(
                self,
                "STREAM_RESUME received after partial_text was already emitted".into(),
            );
        }
        match self.expected_resume {
            Some((exp_seq, exp_hash)) => {
                if seq != exp_seq || !ct_eq(&body_hash, &exp_hash) {
                    return fail(
                        self,
                        "STREAM_RESUME (seq, body_hash) does not match the resume token \
                         held by this reader"
                            .into(),
                    );
                }
                // Prefix-bytes binding (SPEC §10.5 step 6): holding
                // the token is not enough — the chained checksum is
                // computed from the prefix BYTES, so a token-only
                // reader fails here, at the chunk.
                if self.resume_prefix_bytes.is_none() {
                    return fail(
                        self,
                        "STREAM_RESUME cannot be honoured: this reader holds the resume \
                         token but not the prefix bytes it identifies — a resume token \
                         alone does not verify a resumed stream (SPEC §10.5 step 6)"
                            .into(),
                    );
                }
            }
            None if !self.allow_unbound_resume => {
                return fail(
                    self,
                    "STREAM_RESUME received but this reader holds no resume token \
                     (use with_resume(..) or allow_unbound_resume(true))"
                        .into(),
                );
            }
            None => {}
        }
        self.resumed = true;
        self.resume_body_hash = Some(body_hash);
        self.seq_floor = seq;
        events.push(StreamEvent::Resumed {
            seq,
            resume_token: make_resume_token(seq, &body_hash),
        });
    }

    fn dispatch(
        &mut self,
        chunk_type: u8,
        payload: &[u8],
        payload_end: usize,
        events: &mut Vec<StreamEvent>,
    ) {
        match chunk_type {
            CHUNK_PARTIAL_TEXT => {
                match self.parse_partial_text(payload) {
                    Ok((node_id, text, seq)) => {
                        // Sequence discipline (parity with the Python
                        // reader): seq must strictly increase per node —
                        // a replayed or reordered seq fails closed
                        // instead of being emitted as fresh text.
                        if seq < self.seq_floor {
                            events.push(StreamEvent::Error(format!(
                                "PARTIAL_TEXT seq {seq} for node '{node_id}' is below the \
                                 resume seq {} (already delivered before the resume — replay)",
                                self.seq_floor
                            )));
                            self.state = ReaderState::Done;
                            return;
                        }
                        if let Some(&last) = self.last_seq.get(&node_id) {
                            if seq <= last {
                                events.push(StreamEvent::Error(format!(
                                    "PARTIAL_TEXT seq {seq} for node '{node_id}' is not \
                                     greater than last seen seq {last} (out-of-order or duplicate)"
                                )));
                                self.state = ReaderState::Done;
                                return;
                            }
                        }
                        self.last_seq.insert(node_id.clone(), seq);
                        self.emitted_partial = true;
                        self.partial_text
                            .entry(node_id.clone())
                            .or_default()
                            .push_str(&text);
                        events.push(StreamEvent::PartialText { node_id, text, seq });
                    }
                    Err(msg) => {
                        events.push(StreamEvent::Error(msg));
                        self.state = ReaderState::Done;
                    }
                }
            }

            CHUNK_STREAM_RESUME => self.handle_resume(payload, events),

            CHUNK_PARTIAL_STEP => {
                self.step_count += 1;
                if self.step_count > MAX_STREAM_STEPS {
                    events.push(StreamEvent::Error(format!(
                        "Stream exceeds max PARTIAL_STEP count ({MAX_STREAM_STEPS})"
                    )));
                    self.state = ReaderState::Done;
                    return;
                }

                match self.parse_partial_step(payload) {
                    Ok((id, deps)) => {
                        if deps.len() > MAX_DEPS_PER_STEP {
                            events.push(StreamEvent::Error(format!(
                                "TraceStep '{id}' has {} deps, exceeds max {MAX_DEPS_PER_STEP}",
                                deps.len()
                            )));
                            self.state = ReaderState::Done;
                            return;
                        }
                        match self.dag.add_step(&id, &deps) {
                            Ok(()) => events.push(StreamEvent::StepAccepted { id }),
                            Err(e) => {
                                events.push(StreamEvent::Error(e.to_string()));
                                self.state = ReaderState::Done;
                            }
                        }
                    }
                    Err(msg) => {
                        events.push(StreamEvent::Error(msg));
                        self.state = ReaderState::Done;
                    }
                }
            }

            CHUNK_CHECKSUM => {
                // Stream complete — decode full accumulated buffer
                let full = &self.buf[..payload_end];
                // A resumed stream's CHECKSUM is chained to the prefix
                // BYTES (SPEC §10.5 step 5): verify against the bytes
                // THIS reader holds — never a hash the chunk or token
                // merely claims. Without held prefix bytes a resumed
                // stream cannot verify at all (the legacy unbound
                // opt-in included): fail closed before decoding.
                if self.resumed && self.resume_prefix_bytes.is_none() {
                    events.push(StreamEvent::Error(
                        "resumed stream cannot be verified: this reader does not hold \
                         the prefix bytes the resume token identifies (SPEC §10.5 step 6)"
                            .into(),
                    ));
                    self.state = ReaderState::Done;
                    return;
                }
                let reader = SPIFReader {
                    require_signature: self.require_signature,
                    checksum_prefix_bytes: if self.resumed {
                        self.resume_prefix_bytes.clone()
                    } else {
                        None
                    },
                };
                match reader.read(full) {
                    Ok(doc) => {
                        // Partial/payload binding: `Verified` is only
                        // emitted when the partial text shown live
                        // reconciles with the verified payload — a
                        // contradiction fails closed with an Error.
                        match self.partial_binding_error(&doc) {
                            Some(msg) => events.push(StreamEvent::Error(msg)),
                            None => events.push(StreamEvent::Verified {
                                document: Box::new(doc),
                            }),
                        }
                    }
                    Err(e) => events.push(StreamEvent::Error(e.to_string())),
                }
                self.state = ReaderState::Done;
            }

            _ => {
                // Unknown or known-but-non-streaming chunk — buffer silently.
            }
        }
    }
}
