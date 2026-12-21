//! SPIF-RUST-STREAM-DUPKEY-001: the Rust streaming reader must reject
//! duplicate map keys in its streaming chunks (PARTIAL_TEXT,
//! PARTIAL_STEP, STREAM_RESUME) exactly as the Python reader does
//! ("Ambiguous CBOR ... duplicate map key"). Before the fix these
//! handlers decoded with ciborium and iterated fields last-key-wins,
//! so a hand-re-encoded duplicate-key chunk with a recomputed checksum
//! verified in Rust while Python rejected the identical bytes.

use sha2::{Digest, Sha256};
use spif_rust::reader::resume_chain_checksum;
use spif_rust::streaming::{
    parse_resume_token, SPIFStreamReader, SPIFStreamWriter, StreamEvent,
};
use spif_rust::types::*;

const CHUNK_PARTIAL_TEXT: u8 = 0x10;
const CHUNK_PARTIAL_STEP: u8 = 0x13;
const CHUNK_STREAM_RESUME: u8 = 0x12;
const CHUNK_CHECKSUM: u8 = 0xFF;

fn doc(value: &str) -> SPIFDocument {
    SPIFDocument {
        payload: vec![Node {
            id: "n1".into(),
            node_type: "fact".into(),
            value: Value::Text(value.into()),
            confidence: Distribution::certain("logical"),
            refs: vec![],
        }],
        provenance: None,
        semantic: None,
        trace: vec![],
        trace_method: "post-hoc".into(),
        alternatives: vec![],
        delta: None,
        signature: None,
        signatures: vec![],
        task_info: None,
        revocations: Vec::new(),
        timestamp_anchor: None,
    }
}

fn cbor_text(s: &str) -> Vec<u8> {
    assert!(s.len() < 24);
    let mut v = vec![0x60 + s.len() as u8];
    v.extend_from_slice(s.as_bytes());
    v
}

fn cbor_uint(n: u32) -> Vec<u8> {
    if n < 24 {
        vec![n as u8]
    } else if n <= 0xFF {
        vec![0x18, n as u8]
    } else if n <= 0xFFFF {
        vec![0x19, (n >> 8) as u8, n as u8]
    } else {
        let mut v = vec![0x1A];
        v.extend_from_slice(&n.to_be_bytes());
        v
    }
}

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    assert_eq!(b.len(), 32);
    let mut v = vec![0x58, 0x20];
    v.extend_from_slice(b);
    v
}

fn chunk(ct: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![ct];
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// Split a stream into (head, [(type, full_chunk_bytes, payload)]).
fn split(data: &[u8]) -> (Vec<u8>, Vec<(u8, Vec<u8>, Vec<u8>)>) {
    let head_len = 11; // MAGIC (9) + version (2)
    let mut pos = head_len;
    let mut out = Vec::new();
    while pos + 5 <= data.len() {
        let ln = u32::from_be_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        out.push((
            data[pos],
            data[pos..pos + 5 + ln].to_vec(),
            data[pos + 5..pos + 5 + ln].to_vec(),
        ));
        pos += 5 + ln;
        if out.last().unwrap().0 == CHUNK_CHECKSUM {
            break;
        }
    }
    (data[..head_len].to_vec(), out)
}

fn plain_checksum(body: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(body);
    chunk(CHUNK_CHECKSUM, &h.finalize())
}

fn errors(evs: &[StreamEvent]) -> Vec<String> {
    evs.iter()
        .filter_map(|e| match e {
            StreamEvent::Error(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

fn verified(evs: &[StreamEvent]) -> bool {
    evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. }))
}

#[test]
fn dup_partial_text_rejected() {
    let mut w = SPIFStreamWriter::new();
    let mut data = w.open(None).unwrap();
    data.extend(w.partial_text("The sky ", "n1").unwrap());
    data.extend(w.partial_text("is blue.", "n1").unwrap());
    data.extend(w.commit(&doc("The sky is blue.")).unwrap());

    let (head, chunks) = split(&data);
    let mut body = head;
    let mut done = false;
    for (ct, full, payload) in &chunks {
        if *ct == CHUNK_CHECKSUM {
            continue;
        }
        if *ct == CHUNK_PARTIAL_TEXT && !done {
            // {"node_id":"n1", "text":"EVIL ", "seq":0, "text":"The sky "}
            let mut dup = vec![0xA4];
            dup.extend(cbor_text("node_id"));
            dup.extend(cbor_text("n1"));
            dup.extend(cbor_text("text"));
            dup.extend(cbor_text("EVIL "));
            dup.extend(cbor_text("seq"));
            dup.extend(cbor_uint(0));
            dup.extend(cbor_text("text"));
            dup.extend(cbor_text("The sky "));
            let _ = payload;
            body.extend(chunk(CHUNK_PARTIAL_TEXT, &dup));
            done = true;
        } else {
            body.extend(full);
        }
    }
    assert!(done);
    let mut evil = body.clone();
    evil.extend(plain_checksum(&body));

    let mut r = SPIFStreamReader::new();
    let evs = r.feed(&evil);
    assert!(!verified(&evs), "duplicate-key PARTIAL_TEXT verified: {evs:?}");
    assert!(
        errors(&evs).iter().any(|m| m.contains("duplicate map key")),
        "expected duplicate-key error, got {evs:?}"
    );
}

#[test]
fn dup_partial_step_rejected() {
    let mut w = SPIFStreamWriter::new();
    let mut data = w.open(None).unwrap();
    // {"id":"evil", "deps":[], "id":"s1", "deps":[]}
    let mut dup = vec![0xA4];
    dup.extend(cbor_text("id"));
    dup.extend(cbor_text("evil"));
    dup.extend(cbor_text("deps"));
    dup.push(0x80);
    dup.extend(cbor_text("id"));
    dup.extend(cbor_text("s1"));
    dup.extend(cbor_text("deps"));
    dup.push(0x80);
    data.extend(chunk(CHUNK_PARTIAL_STEP, &dup));

    let mut r = SPIFStreamReader::new();
    let evs = r.feed(&data);
    assert!(
        !evs.iter().any(|e| matches!(e, StreamEvent::StepAccepted { .. })),
        "duplicate-key PARTIAL_STEP accepted: {evs:?}"
    );
    assert!(
        errors(&evs).iter().any(|m| m.contains("duplicate map key")),
        "expected duplicate-key error, got {evs:?}"
    );
}

#[test]
fn dup_stream_resume_rejected() {
    // First leg: open + one partial, then the connection "drops".
    let mut w1 = SPIFStreamWriter::new();
    let mut prefix = w1.open(None).unwrap();
    prefix.extend(w1.partial_text("The sky ", "n1").unwrap());
    let token = w1.resume_token().unwrap();
    let (seq, hash) = parse_resume_token(&token).unwrap();

    // Genuine resumed stream (control).
    let mut w2 = SPIFStreamWriter::with_resume(&token, &prefix).unwrap();
    let mut genuine = w2.open(None).unwrap();
    genuine.extend(w2.partial_text("is blue.", "n1").unwrap());
    genuine.extend(w2.commit(&doc("The sky is blue.")).unwrap());
    let mut r = SPIFStreamReader::with_resume(&token, &prefix).unwrap();
    let evs = r.feed(&genuine);
    assert!(verified(&evs), "genuine resumed stream must verify: {evs:?}");

    // Duplicate-key STREAM_RESUME: wrong values first, genuine last
    // (last-key-wins would accept), chained checksum recomputed over
    // the genuine prefix bytes.
    let wrong = Sha256::digest(b"not the prefix hash");
    let mut dup = vec![0xA4];
    dup.extend(cbor_text("seq"));
    dup.extend(cbor_uint(seq + 999));
    dup.extend(cbor_text("body_hash"));
    dup.extend(cbor_bytes(&wrong));
    dup.extend(cbor_text("seq"));
    dup.extend(cbor_uint(seq));
    dup.extend(cbor_text("body_hash"));
    dup.extend(cbor_bytes(&hash));

    let (head, chunks) = split(&genuine);
    let mut body = head;
    let mut done = false;
    for (ct, full, _) in &chunks {
        if *ct == CHUNK_CHECKSUM {
            continue;
        }
        if *ct == CHUNK_STREAM_RESUME && !done {
            body.extend(chunk(CHUNK_STREAM_RESUME, &dup));
            done = true;
        } else {
            body.extend(full);
        }
    }
    assert!(done);
    let cs = resume_chain_checksum(&prefix, &body);
    let mut evil = body.clone();
    evil.extend(chunk(CHUNK_CHECKSUM, &cs));

    let mut r = SPIFStreamReader::with_resume(&token, &prefix).unwrap();
    let evs = r.feed(&evil);
    assert!(!verified(&evs), "duplicate-key STREAM_RESUME verified: {evs:?}");
    assert!(
        errors(&evs).iter().any(|m| m.contains("duplicate map key")),
        "expected duplicate-key error, got {evs:?}"
    );
}
