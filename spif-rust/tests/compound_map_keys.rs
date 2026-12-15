//! Compound (array / map / tag) CBOR map keys are rejected in every chunk,
//! matching the Python reader; scalar keys are not affected by this check.

use sha2::{Digest, Sha256};
use spif_rust::{streaming::SPIFStreamWriter, types::*, SPIFReader};

fn doc() -> SPIFDocument {
    SPIFDocument {
        payload: vec![Node {
            id: "n1".into(),
            node_type: "fact".into(),
            value: Value::Text("x".into()),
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

/// Valid document whose first chunk's payload is replaced and the CHECKSUM recomputed.
fn with_first_chunk(payload: &[u8]) -> Vec<u8> {
    let mut w = SPIFStreamWriter::new();
    let mut data = w.open(None).unwrap();
    data.extend(w.commit(&doc()).unwrap());
    let head = 11;
    let len = u32::from_be_bytes(data[head + 1..head + 5].try_into().unwrap()) as usize;
    let ctype = data[head];
    let mut out = data[..head].to_vec();
    out.push(ctype);
    out.extend((payload.len() as u32).to_be_bytes());
    out.extend(payload);
    let rest_start = head + 5 + len;
    let cks = data.len() - 37;
    out.extend(&data[rest_start..cks]);
    let d = Sha256::digest(&out);
    out.push(0xFF);
    out.extend(32u32.to_be_bytes());
    out.extend(d);
    out
}

fn err_of(data: &[u8]) -> String {
    SPIFReader::new().read(data).err().map(|e| e.to_string()).unwrap_or_default()
}

#[test]
fn rejects_array_map_and_tag_keys() {
    for (name, p) in [
        ("array", vec![0xa1, 0x82, 0x01, 0x02, 0x01]),
        ("map", vec![0xa1, 0xa1, 0x01, 0x02, 0x01]),
        ("tag", vec![0xa1, 0xc1, 0x01, 0x01]),
    ] {
        let e = err_of(&with_first_chunk(&p));
        assert!(e.contains("compound item"), "{name}: {e}");
    }
}

#[test]
fn scalar_keys_not_flagged_by_compound_check() {
    for p in [vec![0xa1, 0x01, 0x01], vec![0xa1, 0x61, b'k', 0x01], vec![0xa1, 0x41, 0x01, 0x01]] {
        assert!(!err_of(&with_first_chunk(&p)).contains("compound item"));
    }
}
