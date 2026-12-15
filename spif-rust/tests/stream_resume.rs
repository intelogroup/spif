//! Stream-resume (SPEC §10.3-10.5) for the Rust writer/reader, including
//! byte-level parity with the Python implementation.

use spif_rust::{
    streaming::{
        make_resume_token, parse_resume_token, verify_resume_token, SPIFStreamReader,
        SPIFStreamWriter, StreamEvent, CHUNK_PARTIAL_STEP, CHUNK_STREAM_RESUME,
    },
    types::*,
};
use std::io::Write;
use std::process::{Command, Stdio};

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

/// First connection: open + two partials, then the connection "drops".
/// Returns (delivered bytes, resume token).
fn first_leg() -> (Vec<u8>, String) {
    let mut w = SPIFStreamWriter::new();
    let mut out = w.open(None).unwrap();
    out.extend(w.partial_text("Hel", "n1").unwrap());
    out.extend(w.partial_text("lo ", "n1").unwrap());
    let tok = w.resume_token().unwrap();
    (out, tok)
}

/// Second connection resumed from `token`; the producer replays everything.
fn second_leg(token: &str, prefix: Option<&[u8]>) -> Vec<u8> {
    let mut w = SPIFStreamWriter::with_resume(token, prefix).unwrap();
    let mut out = w.open(None).unwrap();
    for t in ["Hel", "lo ", "world"] {
        out.extend(w.partial_text(t, "n1").unwrap());
    }
    out.extend(w.commit(&doc("Hello world")).unwrap());
    out
}

fn errors(evs: &[StreamEvent]) -> Vec<String> {
    evs.iter()
        .filter_map(|e| match e {
            StreamEvent::Error(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn wire_ids_do_not_collide() {
    assert_eq!(CHUNK_STREAM_RESUME, 0x12);
    assert_ne!(CHUNK_PARTIAL_STEP, CHUNK_STREAM_RESUME);
}

#[test]
fn token_roundtrip_and_verify() {
    let h = [7u8; 32];
    let t = make_resume_token(5, &h);
    assert_eq!(t.len(), 48);
    assert_eq!(parse_resume_token(&t).unwrap(), (5, h));
    assert!(parse_resume_token("AAAA").is_err());
    let (prefix, tok) = first_leg();
    assert!(verify_resume_token(&tok, &prefix));
    assert!(!verify_resume_token(&tok, b"other"));
    assert!(!verify_resume_token("garbage", &prefix));
}

#[test]
fn resume_roundtrip_verifies_and_emits_only_suffix() {
    let (prefix, tok) = first_leg();
    let data = second_leg(&tok, Some(&prefix));
    let mut r = SPIFStreamReader::with_resume_token(&tok).unwrap();
    let evs = r.feed(&data);
    assert!(errors(&evs).is_empty(), "{:?}", errors(&evs));
    assert!(evs.iter().any(|e| matches!(e, StreamEvent::Resumed { seq: 2, .. })));
    let texts: Vec<_> = evs
        .iter()
        .filter_map(|e| match e {
            StreamEvent::PartialText { text, seq, .. } => Some((text.clone(), *seq)),
            _ => None,
        })
        .collect();
    assert_eq!(texts, vec![("world".to_string(), 2)]);
    assert!(evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. })));
}

#[test]
fn wrong_prefix_bytes_refused_by_writer() {
    let (_, tok) = first_leg();
    assert!(SPIFStreamWriter::with_resume(&tok, Some(b"tampered")).is_err());
}

#[test]
fn unbound_resume_rejected_by_default_but_opt_in_works() {
    let (prefix, tok) = first_leg();
    let data = second_leg(&tok, Some(&prefix));
    let evs = SPIFStreamReader::new().feed(&data);
    assert!(!errors(&evs).is_empty());
    assert!(!evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. })));
    let evs = SPIFStreamReader::new().allow_unbound_resume(true).feed(&data);
    assert!(errors(&evs).is_empty(), "{:?}", errors(&evs));
    assert!(evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. })));
}

#[test]
fn mismatched_token_rejected() {
    let (prefix, tok) = first_leg();
    let data = second_leg(&tok, Some(&prefix));
    let other = make_resume_token(2, &[9u8; 32]);
    let evs = SPIFStreamReader::with_resume_token(&other).unwrap().feed(&data);
    assert!(!errors(&evs).is_empty());
    let other = make_resume_token(3, &parse_resume_token(&tok).unwrap().1);
    let evs = SPIFStreamReader::with_resume_token(&other).unwrap().feed(&data);
    assert!(!errors(&evs).is_empty());
}

#[test]
fn foreign_stream_transplant_fails_chain() {
    // Attacker resumes from a token the consumer does not hold the prefix of:
    // the stream claims the consumer's (seq, hash) but was chained to another.
    let (_, tok) = first_leg();
    let mut w = SPIFStreamWriter::new();
    let mut evil = w.open(None).unwrap();
    evil.extend(w.partial_text("xxx", "n1").unwrap());
    let (_, evil_tok) = {
        let t = w.resume_token().unwrap();
        (0, t)
    };
    let data = second_leg(&evil_tok, None);
    // Reader holds the genuine token; the evil stream's chunk doesn't match it.
    let evs = SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&data);
    assert!(!errors(&evs).is_empty());
    assert!(!evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. })));
}

#[test]
fn checksum_chain_breaks_if_body_tampered() {
    let (prefix, tok) = first_leg();
    let mut data = second_leg(&tok, Some(&prefix));
    // Flip a byte inside the body (after magic/version/flags).
    data[20] ^= 0x01;
    let evs = SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&data);
    assert!(!evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. })));
}

#[test]
fn resumed_partial_not_suffix_of_payload_rejected() {
    let (prefix, tok) = first_leg();
    let mut w = SPIFStreamWriter::with_resume(&tok, Some(&prefix)).unwrap();
    let mut out = w.open(None).unwrap();
    for t in ["Hel", "lo ", "XXXXX"] {
        out.extend(w.partial_text(t, "n1").unwrap());
    }
    out.extend(w.commit(&doc("Hello world")).unwrap());
    let evs = SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&out);
    assert!(!errors(&evs).is_empty());
    assert!(!evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. })));
}

#[test]
fn partial_below_resume_floor_rejected() {
    // Hand-build: STREAM_RESUME{seq:2} then a partial with seq 0.
    let (prefix, tok) = first_leg();
    let mut w = SPIFStreamWriter::with_resume(&tok, Some(&prefix)).unwrap();
    let mut out = w.open(None).unwrap();
    // A fresh non-resumed writer's first partial carries seq 0.
    let mut plain = SPIFStreamWriter::new();
    plain.open(None).unwrap();
    out.extend(plain.partial_text("Hel", "n1").unwrap());
    out.extend(w.commit(&doc("Hello ")).unwrap());
    let evs = SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&out);
    assert!(!errors(&evs).is_empty());
}

fn resume_chunk(seq: u64, hash: &[u8]) -> Vec<u8> {
    // map(2) {"seq": seq, "body_hash": bytes}; helpers kept tiny.
    let mut p = vec![0xa2, 0x63, b's', b'e', b'q', seq as u8];
    p.extend([0x69]);
    p.extend(b"body_hash");
    p.push(0x58);
    p.push(hash.len() as u8);
    p.extend(hash);
    let mut v = vec![CHUNK_STREAM_RESUME];
    v.extend((p.len() as u32).to_be_bytes());
    v.extend(p);
    v
}

fn header_only() -> Vec<u8> {
    let mut w = SPIFStreamWriter::new();
    w.open(None).unwrap()
}

#[test]
fn strict_field_contract() {
    let h = [1u8; 32];
    let tok = make_resume_token(1, &h);
    // short body_hash
    let mut d = header_only();
    d.extend(resume_chunk(1, &[1u8; 31]));
    assert!(!errors(&SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&d)).is_empty());
    // well-formed chunk is accepted
    let mut d = header_only();
    d.extend(resume_chunk(1, &h));
    let evs = SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&d);
    assert!(evs.iter().any(|e| matches!(e, StreamEvent::Resumed { .. })));
    // twice -> error
    let mut d = header_only();
    d.extend(resume_chunk(1, &h));
    d.extend(resume_chunk(1, &h));
    assert!(!errors(&SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&d)).is_empty());
}

// ---------------------------------------------------------------------------
// Python parity
// ---------------------------------------------------------------------------

fn python() -> Option<String> {
    let py = std::env::var("SPIF_PYTHON").unwrap_or_else(|_| "python3".into());
    let ok = Command::new(&py)
        .args(["-c", "import spif.streaming"])
        .current_dir("../spif-py")
        .env("PYTHONPATH", "../spif-py")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    ok.then_some(py)
}

fn run_py(py: &str, script: &str, stdin: &[u8]) -> Vec<u8> {
    let mut c = Command::new(py)
        .args(["-c", script])
        .env("PYTHONPATH", "../spif-py")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success());
    o.stdout
}

#[test]
fn python_written_resume_stream_read_by_rust() {
    let Some(py) = python() else {
        eprintln!("skip: python spif not importable");
        return;
    };
    let (prefix, tok) = first_leg();
    let script = r#"
import sys
from spif.streaming import SPIFStreamWriter
from spif.types import *
tok = sys.stdin.buffer.read().decode()
w = SPIFStreamWriter(resume_from=tok)
sys.stdout.buffer.write(w.open())
for t in ("Hel", "lo ", "world"):
    sys.stdout.buffer.write(w.partial_text(t, "n1"))
import spif.streaming as s
doc = SPIFDocument(payload=[Node(id="n1", type="fact", value="Hello world",
      confidence=Distribution.certain("logical"))])
sys.stdout.buffer.write(w.commit(doc))
"#;
    let _ = prefix;
    let data = run_py(&py, script, tok.as_bytes());
    let evs = SPIFStreamReader::with_resume_token(&tok).unwrap().feed(&data);
    assert!(errors(&evs).is_empty(), "{:?}", errors(&evs));
    assert!(evs.iter().any(|e| matches!(e, StreamEvent::Verified { .. })));
}

#[test]
fn rust_written_resume_stream_read_by_python() {
    let Some(py) = python() else {
        eprintln!("skip: python spif not importable");
        return;
    };
    let (prefix, tok) = first_leg();
    let data = second_leg(&tok, Some(&prefix));
    let script = r#"
import sys
from spif.streaming import SPIFStreamReader
raw = sys.stdin.buffer.read()
tok, data = raw[:48].decode(), raw[48:]
r = SPIFStreamReader(resume_token=tok)
evs = list(r.feed(data))
kinds = [e.type for e in evs]
bad = [e for e in evs if e.type == "error"]
print("verified" if "verified" in kinds and not bad else "FAIL " + repr(kinds))
"#;
    let mut input = tok.clone().into_bytes();
    input.extend(&data);
    let out = String::from_utf8(run_py(&py, script, &input)).unwrap();
    assert_eq!(out.trim(), "verified", "{out}");
}
