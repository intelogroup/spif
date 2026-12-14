//! Re-sealed (valid checksum) malformed documents must be rejected, matching
//! spif-py's behaviour.
use sha2::{Digest, Sha256};
use spif_rust::SPIFReader;

const FIXTURE: &str = "../examples/fixtures/sample_valid.spif";

fn chunks(data: &[u8], head: usize) -> Vec<(u8, Vec<u8>)> {
    let mut off = head;
    let mut out = Vec::new();
    while off + 5 <= data.len() {
        let t = data[off];
        let n = u32::from_be_bytes(data[off + 1..off + 5].try_into().unwrap()) as usize;
        out.push((t, data[off + 5..off + 5 + n].to_vec()));
        off += 5 + n;
    }
    out
}

fn rebuild(head: &[u8], cs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = head.to_vec();
    for (t, d) in cs {
        if *t == 0xFF { continue; }
        out.push(*t);
        out.extend((d.len() as u32).to_be_bytes());
        out.extend(d);
    }
    let sum = Sha256::digest(&out);
    out.push(0xFF);
    out.extend(32u32.to_be_bytes());
    out.extend(sum);
    out
}

fn find_head(_data: &[u8]) -> usize {
    spif_rust::MAGIC.len() + 2 // magic + version + reserved byte
}

#[test]
fn baseline_roundtrips_through_rebuild() {
    let data = std::fs::read(FIXTURE).unwrap();
    let head = find_head(&data);
    let cs = chunks(&data, head);
    let rebuilt = rebuild(&data[..head], &cs);
    assert!(SPIFReader::new().read(&rebuilt).is_ok(), "rebuild helper must produce a valid doc");
}

fn mutate_chunk(t: u8, new: &[u8]) -> Vec<u8> {
    let data = std::fs::read(FIXTURE).unwrap();
    let head = find_head(&data);
    let mut cs = chunks(&data, head);
    for c in cs.iter_mut() { if c.0 == t { c.1 = new.to_vec(); } }
    rebuild(&data[..head], &cs)
}

#[test]
fn malformed_header_is_rejected() {
    assert!(SPIFReader::new().read(&mutate_chunk(0x00, &[0xff, 0xff])).is_err());
}

#[test]
fn non_text_map_key_is_rejected() {
    // {1: 2} as the HEADER
    assert!(SPIFReader::new().read(&mutate_chunk(0x00, &[0xa1, 0x01, 0x02])).is_err());
}

#[test]
fn unknown_tag_is_rejected() {
    // tag(6, {}) as the HEADER
    assert!(SPIFReader::new().read(&mutate_chunk(0x00, &[0xc6, 0xa0])).is_err());
}
