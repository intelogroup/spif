# SPIF — Semantic Provenance Inference Format
## Specification v1.0

**MIME type:** `application/x-spif`  
**File extension:** `.spif`  
**Status:** v1.0 wire contract is locked and stable. All implementations MUST support reading v0.2 documents for backward compatibility. Addenda through **v1.3** (see Appendix B) extend the format without changing the wire contract: v1.2 was informational; v1.3 makes the trust layer (revocation, timestamp anchoring, cross-document resolution) normative and adds a conformance kit (`vectors/`). **v2.0** (Appendix B) is the first breaking wire change: wire `0x03`, the canonical-CBOR convergence of §4.1; legacy documents remain fully readable under their own version's rules.

---

## 1. Purpose

SPIF is a binary container format for AI-generated content. It co-locates the generated output with its provenance (which model, when, at what temperature), its uncertainty (per-node probability distributions), and its reasoning trace — in a single self-describing, integrity-verified document.

Design goals:
- **Verifiable**: SHA-256 checksum and optional ed25519 signature over the full document body
- **Typed uncertainty**: every content node carries a probability distribution, not just a confidence score
- **Streaming-native**: a stream reader can display tokens as they arrive; a file reader sees the complete document
- **Compact**: CBOR binary encoding with optional zlib compression
- **Interoperable**: readable by any implementation that follows this spec; CBOR is an IETF standard (RFC 8949)

---

## 2. File Layout

A SPIF document is a sequence of bytes with the following structure:

```
MAGIC (9 bytes)
VERSION (1 byte)
FLAGS (1 byte)
CHUNK...  (zero or more chunks)
CHECKSUM chunk (required, always last)
```

All multi-byte integers are **big-endian** unless otherwise noted.

### 2.1 Magic Bytes

```
\x89 S P I F \r \n \x1a \n
```

Nine bytes: `89 53 50 49 46 0D 0A 1A 0A`.

The pattern mirrors the PNG magic bytes. The leading `\x89` flags the file as binary to tools that inspect the first byte. The `\r\n\x1a\n` sequence detects common line-ending corruptions and rejects plain-text tools that might accidentally process binary files.

### 2.2 Version Byte

The wire format version is `0x03`. Versions `0x01` and `0x02` are the legacy wire formats; `0x03` carries the canonical-CBOR convergence to IETF deterministic serialization (§4.1) and ships as the v2.0 format release — the breaking change the v1.0 text reserved the major bump for. (Release 2.0, wire `0x03`: the two numberings are deliberately independent.)

Writers MUST emit `0x03`. Readers MUST support versions `0x01`, `0x02`, and `0x03`, applying each version's own canonical rule (§4.1) — a legacy document is never re-judged under a newer version's rules. Readers encountering an unknown version MUST raise `SPIFVersionError` rather than attempting to parse.

**v0.1 compatibility**: Readers MUST gracefully handle v0.1 documents, which do not have:
- `flags2` field in the HEADER chunk
- `semantics` field in Distribution (default to `"epistemic"`)
- SIGNATURE / MULTISIG chunks
- STREAM_RESUME chunk

### 2.3 Flags Byte

A bitmask indicating which optional chunk types are present:

| Bit | Mask         | Meaning                                    |
|-----|--------------|--------------------------------------------|
| 0   | `0b00000001` | PROVENANCE chunk present                   |
| 1   | `0b00000010` | SEMANTIC chunk present                     |
| 2   | `0b00000100` | TRACE chunk present                        |
| 3   | `0b00001000` | ALTS chunk present                         |
| 4   | `0b00010000` | DELTA chunk present                        |
| 5   | `0b00100000` | SIGNATURE chunk present (v0.2+)            |
| 6   | `0b01000000` | MULTISIG chunk present (v0.2+)             |
| 7   | `0b10000000` | Streaming document (SSPIF, v0.2+)          |

Readers SHOULD use this byte to pre-allocate or fast-path. Readers MUST NOT rely on it for correctness — the ground truth is the chunk sequence itself.

---

## 3. Chunk Framing

Every chunk has the same 5-byte header:

```
chunk_type     (1 byte,  uint8)
payload_length (4 bytes, uint32 big-endian)
payload        (payload_length bytes)
```

The payload is a CBOR-encoded value (see §4), except CHECKSUM whose payload is raw bytes (see §6.11). Unknown chunk types MUST be skipped — forward compatibility requires this. A reader that rejects unknown chunk types is not conformant.

### 3.1 Chunk Type Registry

| ID     | Name           | Required | Compressible | Description                                      |
|--------|----------------|----------|--------------|--------------------------------------------------|
| `0x00` | HEADER         | Yes      | No           | Version, flags, creation timestamp              |
| `0x01` | PROVENANCE     | No       | No           | Source model, temperature, input hash           |
| `0x02` | SEMANTIC       | No       | Yes          | Dense embedding vector + covariance             |
| `0x03` | TRACE          | No       | Yes          | Reasoning trace DAG                             |
| `0x04` | PAYLOAD        | Yes      | Yes          | Content node array (the main output)            |
| `0x05` | ALTS           | No       | Yes          | Alternative payload hypotheses with weights     |
| `0x06` | DELTA          | No       | Yes          | Diff from a base document                       |
| `0x07` | SIGNATURE      | No       | No           | Single ed25519 signature (v0.2+)                |
| `0x08` | MULTISIG       | No       | No           | Multiple ed25519 signatures (v0.2+)             |
| `0x09` | TASK           | No       | No           | Task/run envelope metadata (v1.1)               |
| `0x0A` | ROLES          | No       | No           | Signer-role manifest (v1.1; see registry note)   |
| `0x0B` | REVOCATION     | No       | No           | Signed revocation statements (v1.3, §6.12)       |
| `0x0C` | TIMESTAMP      | No       | No           | TSA timestamp anchor (v1.3, §6.13)               |
| `0xFF` | CHECKSUM       | Yes      | No           | SHA-256 over all preceding bytes                |
| `0x10` | PARTIAL_TEXT   | No       | No           | Streaming text fragment (SSPIF only)            |
| `0x11` | STREAM_META    | No       | No           | Early stream metadata (SSPIF, reserved)         |
| `0x12` | STREAM_RESUME  | No       | No           | Resume point for dropped streams (SSPIF v0.2+)  |

IDs `0x0D`–`0x0F` and `0x13`–`0xFE` are reserved for future use. Readers MUST skip them.

**Registry note (v1.3 correction):** earlier drafts of this registry listed `0x0A` as
REVOCATION. The reference implementations have shipped `0x0A` as ROLES since v1.1, and
documents in the wild rely on that assignment, so v1.3 corrects the registry to match the
implementations: `0x0A` is ROLES. The signed revocation statements sketched in v1.2 are
assigned `0x0B` (see §6.12, §7.7).

### 3.2 Required Chunk Order

A conformant writer MUST emit chunks in this order:

```
MAGIC + VERSION + FLAGS
HEADER
[PROVENANCE]
[SEMANTIC]
[TRACE]
PAYLOAD
[ALTS]
[DELTA]
[SIGNATURE]
[MULTISIG]
[REVOCATION]
[TIMESTAMP]
CHECKSUM
```

REVOCATION and TIMESTAMP (v1.3) are **post-signature** chunks: they are emitted after the
auth chunks, are never part of the signing body (§7.2), and may also be attached to an
existing document later (by the signer or an archival service) provided CHECKSUM is
recomputed. Attaching them does not alter the signed bytes.

Readers MUST NOT require this order but SHOULD process chunks in order of appearance. Missing a required chunk (HEADER, PAYLOAD, CHECKSUM) MUST raise `SPIFFormatError`.

---

## 4. CBOR Encoding

All chunk payloads are CBOR-encoded (RFC 8949), except CHECKSUM which is raw bytes. CBOR is used because it is:
- Compact (no field names in the wire format for arrays)
- Self-describing (tag numbers carry type information)
- Widely implemented

### 4.1 Canonical Mode

Canonical CBOR is **per wire version**. The rule a document is written and judged under is the rule of its own version byte (§2.2):

- **Wire `0x03` — deterministic.** Writers MUST encode every chunk in IETF deterministic CBOR (draft-ietf-cbor-serialization §5; RFC 8949 §4.2.1): definite lengths only, shortest-form arguments, map keys sorted by the bytewise lexicographic order of their encodings, shortest-form floats with the single canonical NaN, and minimal bignums. This applies signed or unsigned — at `0x03` there is one encoding. Readers MUST enforce the full deterministic form on every chunk of a document that carries a signature, and MUST reject duplicate map keys in any document. Readers accept encoding variability in *unsigned* `0x03` documents from other encoders, as before.
- **Wire `0x01`/`0x02` — legacy.** Writers sorted map keys by length, then lexicographic (the RFC 8949 §4.2.3 order), with no indefinite-length items in signed documents. Readers enforce the subset those writers emitted — definite lengths, shortest-form arguments, no duplicate keys — on signed documents, and do not check key order, float form, or bignum form. Legacy documents verify exactly as they did when written.

**Relation to draft-ietf-cbor-serialization (work in progress).** draft-ietf-cbor-serialization-12 (October 2026; updates RFC 8949 if approved) normatively defines *deterministic serialization* and, in its Appendix G, *serialization checking*: a decoder that rejects well-formed input failing the serialization rules. SPIF's reader enforcement is serialization checking in that sense, applied to every chunk of a document that carries a signature, with the rule set selected by the document's version. This remains consistent with the draft's §5.3.1 rationale: SPIF signatures verify over the transmitted bytes, so deterministic checking is a form rule, not a reconstruction requirement.

**Decision record.** Earlier revisions of this section recorded two divergences from the draft — the §4.2.3 writer key order, and unenforced float/bignum minimality — as an open decision, because aligning would change canonical bytes. The decision was taken on 2026-11-07: align, at the wire `0x03` boundary, while the format is pre-adoption and the switch costs the least it ever will. The migration plan is `docs/CBOR-DETERMINISTIC-MIGRATION.md`.

### 4.2 Custom CBOR Tags

SPIF reserves tag numbers 1000–1099 for its own types:

| Tag    | Name         | Value type              | Description                            |
|--------|--------------|-------------------------|----------------------------------------|
| `1000` | Distribution | CBOR map (see §5.1)     | Probability distribution over [0, 1]  |
| `1001` | NodeRef      | CBOR text string        | Reference to another node by `id`, or cross-document (see below) |
| `1002` | Embedding    | CBOR array of float32   | Dense vector (semantic embedding)      |

Readers MUST resolve these tags to their typed representations. Unknown tags MUST be passed through unmodified.

---

## 5. Data Types

### 5.1 Distribution

Encoded as `CBOR tag 1000` wrapping a map:

```
{
  "mean":      float64    (required) — expected value, in [0.0, 1.0]
  "var":       float64    (required) — variance, >= 0
  "shape":     text       (required) — "gaussian" | "beta" | "bimodal" | "uniform" | "point"
  "semantics": text       (required in v0.2; defaults to "epistemic" for v0.1 compat)
  "p5":        float64    (optional) — 5th percentile
  "p95":       float64    (optional) — 95th percentile
}
```

**Semantics vocabulary** — what `mean` represents:

| Value                | Meaning                                                     |
|----------------------|-------------------------------------------------------------|
| `"epistemic"`        | Subjective confidence (most general; use when uncertain)   |
| `"factual_accuracy"` | P(claim is factually correct)                              |
| `"output_stability"` | P(model produces equivalent output on retry)               |
| `"token_probability"`| Mean per-token softmax probability (from logprobs)         |
| `"custom:<name>"`    | Application-specific; suppresses unknown-semantics warning |

Writers SHOULD use a known semantics value. Readers MUST accept unknown values without error.

### 5.2 Node

Encoded as a CBOR map:

```
{
  "id":         text           (required) — stable identifier within this document
  "type":       text           (required) — node type (see §5.3)
  "value":      any            (required) — content; type depends on node type
  "confidence": Distribution   (required) — uncertainty over this node's value
  "refs":       [NodeRef...]   (optional) — references to other nodes this depends on
}
```

### 5.3 Node Types

| Type            | `value` type    | Description                                              |
|-----------------|-----------------|----------------------------------------------------------|
| `"text"`        | text string     | Natural language text                                    |
| `"fact"`        | text string     | A factual claim                                          |
| `"code"`        | text string     | Source code                                              |
| `"concept"`     | text string     | Abstract concept or category label                       |
| `"multimodal"`  | bytes or map    | Binary payload (image, audio, etc.) or structured data   |
| `"tool_call"`   | map (see below) | AI tool/function invocation (v0.2+)                     |
| `"tool_result"` | map (see below) | Result of a tool invocation (v0.2+)                     |

**Tool call node value schema:**
```
{
  "name":      text   — function name
  "arguments": map    — JSON-compatible argument map
  "call_id":   text   — unique call identifier for correlation
}
```

**Tool result node value schema:**
```
{
  "call_id":    text    — matches the tool_call node's call_id
  "content":    any     — result value (may be any CBOR type)
  "is_error":   bool    — true if the tool returned an error
  "error_type": text    (optional, v1.1) — exception class name (e.g. "TimeoutError")
  "error_code": text    (optional, v1.1) — machine-readable error code constant
  "latency_ms": float64 (optional, v1.1) — tool execution time in milliseconds
}
```

**Standard `error_code` values (v1.1):** `"PermissionError"` | `"TimeoutError"` | `"RateLimitError"` | `"ValidationError"` | `"ConnectionError"`

Link a `"text"` response node to the tool results it consumed using `refs`.

### 5.4 TraceStep

Encoded as a CBOR map:

```
{
  "id":           text           (required) — stable identifier
  "type":         text           (required) — step type (see below)
  "content":      any            (required) — step description or structured data
  "confidence":   Distribution   (required) — confidence in this step
  "deps":         [text...]      (optional) — IDs of steps this depends on (DAG edges)
  "alternatives": [any...]       (optional) — other values considered for this step
}
```

**Step types:** `"hypothesis"` | `"evidence"` | `"inference"` | `"conclusion"`

The `deps` array forms a DAG. Writers MUST NOT produce cycles. Readers SHOULD validate acyclicity.

### 5.5 Provenance

Encoded as a CBOR map:

```
{
  "source_model":  text    (required) — model identifier (e.g. "claude-sonnet-4-6")
  "model_version": text    (optional) — specific version/revision
  "temperature":   float64 (optional) — sampling temperature used
  "input_hash":    text    (optional) — SHA-256 hex of the generating prompt
  "context_ref":   text    (optional) — content_id() of the preceding document (multi-turn)
  "timestamp_ms":  uint64  (required) — Unix epoch milliseconds of generation
  "attempt":       uint32  (optional, v1.1) — retry index; 0 = first attempt
  "task_id":       text    (optional, v1.1) — stable parent task identifier across retries
}
```

`attempt` and `task_id` are included in the `content_id()` hash so each retry produces a distinct document ID even if the payload is identical.

### 5.6 SemanticLayer

Encoded as a CBOR map:

```
{
  "embedding_model": text           (required) — coordinate system identifier
  "dim":             uint32         (required) — embedding dimensionality
  "embedding":       Embedding tag  (required) — dense float32 vector, length == dim
  "covariance":      [[float64...]] (optional) — dim×dim covariance matrix
}
```

### 5.7 Alternative

Within the ALTS chunk's `"alts"` array:

```
{
  "weight": float64    — probability weight
  "nodes":  [Node...]  — alternative payload
}
```

The ALTS chunk also carries a top-level `"normalized"` boolean. When `true`, weights MUST sum to `1.0 ± 0.01`. When `false`, weights are unnormalized scores.

### 5.8 Signature

Encoded as a CBOR map:

```
{
  "algorithm": text   (required) — "ed25519" | "ml-dsa-65" | "ed25519+ml-dsa-65" (see §7.5)
  "signer":    text   (required) — URL or stable identifier for the signing key
  "signature": bytes  (required) — raw signature; length depends on `algorithm` (see §7.5)
  "key_id":    text   (optional) — rotation hint or secondary key identifier
}
```

Readers MUST treat an unrecognized `algorithm` value as "signature present but unverifiable by this reader" rather than a format error — they SHOULD still parse and expose the chunk, but MUST NOT report the document as VALID on the strength of a signature they cannot check. This lets older readers coexist with documents signed under algorithms introduced after they were built.

---

## 6. Chunk Payload Schemas

### 6.1 HEADER (`0x00`)

```
{
  "version":    uint8    — FORMAT_VERSION (currently 0x02)
  "flags":      uint8    — same flags byte as in the file header
  "flags2":     uint8    — extended flags (v0.2+; absent in v0.1)
  "created_ms": uint64   — document creation time (Unix epoch ms)
}
```

**Extended flags (`flags2`) bitmask:**

| Bit | Mask         | Meaning                                                      |
|-----|--------------|--------------------------------------------------------------|
| 0   | `0b00000001` | Chunk payloads are zlib-compressed (see §9)                  |
| 1   | `0b00000010` | Chunk payloads are zstd-compressed instead of zlib (v1.1)    |
| 2   | `0b00000100` | A TASK chunk (`0x09`) is present in this document (v1.1)     |

Bits 0 and 1 are mutually exclusive. If both are set the reader MUST raise `SPIFFormatError`.

### 6.2 PROVENANCE (`0x01`)

The Provenance map (§5.5). Never compressed — routers and validators may inspect it without decompressing the document.

### 6.3 SEMANTIC (`0x02`)

The SemanticLayer map (§5.6). May be compressed.

### 6.4 TRACE (`0x03`)

```
{
  "method": text           — trace production method (see below)
  "steps":  [TraceStep...] — ordered list of reasoning steps
}
```

**Trace methods:** `"post-hoc"` | `"live"` | `"verified"`

| Value        | Meaning                                                            |
|--------------|--------------------------------------------------------------------|
| `"post-hoc"` | Model narrates reasoning after producing output (most LLM CoT)    |
| `"live"`     | Trace generated simultaneously with output (tool calls, structured gen) |
| `"verified"` | Derived from model internals (mechanistic interpretability)        |

May be compressed.

### 6.5 PAYLOAD (`0x04`)

A CBOR array of Node maps (§5.2). MUST contain at least one node. May be compressed.

### 6.6 ALTS (`0x05`)

```
{
  "normalized": bool          — whether weights are probabilities (sum to 1.0)
  "alts": [Alternative...]    — array of alternatives
}
```

May be compressed.

### 6.7 DELTA (`0x06`)

```
{
  "base_hash": text      — content_id() of the base document (see §8)
  "changes":   [dict...] — list of application-defined change records
}
```

The schema of individual change records is application-defined. May be compressed.

### 6.8 SIGNATURE (`0x07`)

A single Signature map (§5.8). Never compressed. See §7 for signing protocol.

### 6.9 MULTISIG (`0x08`)

A CBOR array of Signature maps. Never compressed.

### 6.10 TASK (`0x09`) — v1.1

Task/run envelope metadata. Never compressed — monitoring infrastructure may inspect it without decompressing the document. Present only when `FLAG_HAS_TASK` (`flags2 & 0x04`) is set.

```
{
  "task_id":     text    (required) — stable identifier shared across retries of the same task
  "attempt":     uint32  (optional) — retry index (0 = first attempt)
  "status":      text    (optional) — "ok" | "failed" | "aborted"
  "total_ms":    uint64  (optional) — total wall-clock time for this attempt in milliseconds
  "tool_count":  uint32  (optional) — number of tool calls made
  "error_count": uint32  (optional) — number of tool calls that returned is_error=true
}
```

The TASK chunk MUST be emitted immediately after the HEADER chunk. Old readers (pre-v1.1) will skip it per the unknown-chunk-skip rule (§3.1).

### 6.11 CHECKSUM (`0xFF`)

Raw 32 bytes — SHA-256 digest. **Not CBOR-encoded.** The `payload_length` field will be exactly `32`. Readers MUST verify this and raise `SPIFFormatError` if the length differs.

### 6.12 REVOCATION (`0x0B`) — v1.3

A CBOR array of **signed revocation statements** (§7.7). Never compressed. A statement is
issued by one of the document's own signers, after signing, to retract trust in this specific
artifact; it is never part of the initial signing pass. Statements may also travel
out-of-band in a revocation-list file (§7.7) instead of, or in addition to, this chunk.

```
[{
  "artifact_digest": text  (required) — SHA-256 hex of the signing body (§7.7)
  "signer":          text  (required) — base64 raw ed25519 public key of the revoking signer;
                                        MUST be one of the document's SIGNATURE/MULTISIG signers
  "issued_ms":       uint64 (required) — Unix epoch ms when the revocation was issued
  "reason":          text  (required) — "compromised" | "retracted" | "superseded" | "other"
  "signature":       bytes (required) — ed25519 signature by `signer`'s key over the canonical
                                        CBOR of this map without the "signature" field
}, ...]
```

Because REVOCATION is a post-signature chunk and CHECKSUM is always last (§3.2), attaching a
statement to an existing document changes that copy's checksum — it does not and cannot
retroactively alter the originally-signed bytes. See §7.7 for verification semantics,
including the REVOKED trust status and the treatment of forged statements.

> **History:** v1.2 sketched this chunk at `0x0A` carrying *unsigned key-revocation records*
> asserted by third parties. That design was never implemented; `0x0A` shipped as ROLES
> (see the §3.1 registry note), and unsigned third-party assertions cannot ground a trust
> status. v1.3 supersedes the sketch with the signer-issued signed-statement model above.

### 6.13 TIMESTAMP (`0x0C`) — v1.3

An optional timestamp anchor: a timestamp authority's (TSA) countersignature binding this
artifact to a point in time. Never compressed. Post-signature chunk (§3.2).

```
{
  "authority": text  (required) — stable identifier for the TSA; for a self-describing TSA,
                                   the base64 raw ed25519 public key
  "time_ms":   uint64 (required) — Unix epoch ms asserted by the TSA
  "token":     bytes (required) — ed25519 countersignature by the TSA key over the canonical
                                   CBOR of {"artifact_digest": <hex>, "time_ms": <uint64>}
}
```

Absence of a TIMESTAMP chunk never invalidates a document. See §7.8 for verification
semantics (verified / unverified / absent).

---

## 7. Integrity and Authentication

### 7.1 Checksum

The CHECKSUM chunk payload is SHA-256 over every byte from the first byte of MAGIC through the last byte before the CHECKSUM chunk header:

```
checksum = SHA-256(MAGIC || VERSION || FLAGS || all_chunks_before_checksum)
```

Readers MUST verify this immediately after parsing the CHECKSUM chunk. A mismatch MUST raise `SPIFChecksumError`.

When `FLAG_COMPRESSED` is set (`flags2 & 0x01`), the checksum covers the **compressed** payloads. Decompression happens after verification.

### 7.2 Signature

The ed25519 signature covers the **signing body**: all bytes from MAGIC through the last byte before the first SIGNATURE or MULTISIG chunk. CHECKSUM is emitted after all authentication chunks and therefore covers the signature bytes as well.

```
signing_body = MAGIC || VERSION || FLAGS || <all chunks before first auth chunk>
signature = ed25519_sign(private_key, signing_body)
```

A document carries exactly one attestation: a SIGNATURE chunk or a MULTISIG chunk, never both. Writers MUST NOT emit both chunk types in one document, and readers MUST reject a document in which both are present. The two chunk types encode the same claim — the signer set, which is part of the document's meaning — so accepting both would let their entries union into a signer set no signer attested: any holder of a signed envelope could append the other chunk type carrying their own entry, signed over the public `signing_body`, and be reported as an attested signer, gaining the authority signer-set membership confers (e.g. revocation). Every signature in the document's single authentication chunk MUST verify against the same `signing_body`, namely the bytes before the first authentication chunk.

Writers MUST use a two-pass approach:
1. Assemble the unsigned body (all chunks before SIGNATURE / MULTISIG)
2. Sign that unsigned body
3. Append the SIGNATURE chunk or the MULTISIG chunk
4. Append CHECKSUM as the final chunk

Readers verify by locating the first SIGNATURE or MULTISIG chunk, taking all preceding bytes as `signing_body`, and calling `ed25519_verify(public_key, signing_body, sig.signature)` for every signature in the document's single authentication chunk.

`signer` SHOULD be a stable, publicly fetchable URL, e.g. `https://keys.anthropic.com/claude-sonnet-4-6.pub`.

### 7.3 Strict Mode

Readers SHOULD support a `require_signature=True` mode (also activatable via `SPIF_REQUIRE_SIGNATURE=1` environment variable) that rejects unsigned documents. Production AI pipelines SHOULD use strict mode.

```python
reader = SPIFReader.strict()        # Python
let reader = SPIFReader::strict();  // Rust
```

**Caller guidance:** A successful lenient parse MUST NOT be treated as authenticity. Authenticity requires `SPIFReader::strict()` or equivalent verify path; lenient readers are for inspection only.

### 7.4 Key Management

Keys are managed outside the format. The `SPIFKeyStore` reference implementation stores raw 32-byte ed25519 public keys as `{key_id_slug}.pub` files in a directory, with `revoked.json` for revocation.

Production deployments SHOULD:
- Maintain a revocation list
- Rotate keys periodically via mnemonic-derived key generation
- Use the `signer` URL as the stable identifier in `Signature.signer`

### 7.5 Post-Quantum and Hybrid Signatures (v1.2, informational)

This section describes a **forward-compatible, non-breaking** extension to §7.2. It does not
change the wire format locked in v1.0/v1.1; it defines new `Signature.algorithm` values that
existing MULTISIG framing already accommodates. Adoption is OPTIONAL until a future major
version mandates it.

**Status update (v1.4):** the hybrid form defined here is now **normative and
implemented** — see §7.9, which governs the signer encoding, the reader gate modes,
and the revocation binding wherever this informational text is silent or differs.
PQ-only (`"ml-dsa-65"`) signing is likewise implemented (§7.9.5).

**Rationale.** Ed25519 is a classical elliptic-curve scheme. A sufficiently capable quantum
computer breaks it retroactively — an adversary can record a signed `.spif` document today and
forge or repudiate equivalent signatures once such hardware exists ("harvest now, forge later").
Because SPIF documents are meant to remain independently verifiable for decades (§1, §8), the
signature layer needs an upgrade path that does not require re-issuing every historical document.

**Algorithm values:**

| `algorithm` value      | Meaning                                                        | `signature` length |
|-------------------------|------------------------------------------------------------------|---------------------|
| `"ed25519"`             | Classical only (existing v0.2 behavior)                          | 64 bytes            |
| `"ml-dsa-65"`            | Post-quantum only — FIPS 204 (ML-DSA / CRYSTALS-Dilithium, level 3) | 3309 bytes          |
| `"ed25519+ml-dsa-65"`    | **Hybrid**: concatenation of an ed25519 signature and an ML-DSA-65 signature over the same `signing_body` | 64 + 3309 bytes, ed25519 first |
| `"ed25519+ml-dsa-65-bound"` | **Hybrid, signer-bound** (§7.10): both components sign a transcript committing to both public keys | 64 + 3309 bytes, ed25519 first |

**Hybrid signing (recommended during the transition period).** A writer produces a hybrid
signature by signing the same `signing_body` (§7.2) independently under both algorithms and
concatenating the raw signature bytes, ed25519 first. A document is considered validly signed
if the **classical component** verifies; PQ verification is additionally REQUIRED once a reader
operates in `require_pq=True` mode. This means:

- Readers without PQ support can still verify the ed25519 component and treat the document as
  signed exactly as they do today — full backward compatibility.
- Readers with PQ support SHOULD verify both components and MUST report a hybrid signature as
  INVALID if either component fails, when operating in a mode that checks PQ signatures.
- A document signed only with `"ml-dsa-65"` is invisible (unverifiable, not invalid — see §7.2
  amendment above) to readers that lack a PQ implementation; writers targeting mixed reader
  populations SHOULD prefer the hybrid form over PQ-only.

MULTISIG (§6.9) MAY also be used to attach independent single-algorithm signatures from
different keys rather than a single hybrid entry — both patterns are valid; hybrid concatenation
is preferred when the two components represent the *same* signer's key material.

### 7.6 Key Revocation and Re-attestation (v1.2, informational)

Long-lived documents need a way to express "this key was later revoked" without invalidating
signatures that were legitimate at signing time, and a way to extend trust in an old document
once its original algorithm is considered weak.

- **Revocation chunk** — as sketched here in v1.2 (unsigned key-revocation records at `0x0A`),
  this mechanism was never implemented. v1.3 replaces it with signer-issued **signed
  revocation statements** at `0x0B` — see §6.12 and §7.7, which are normative. Key-level
  revocation lists (§7.4) remain a separate, complementary mechanism.
- **Timestamp-bound trust**: a reader encountering a REVOCATION entry for the signing key MUST
  still report the signature as having been VALID_AT(`signed_ms`) if `signed_ms` in HEADER
  predates the revocation timestamp, and SHOULD surface both facts to the caller rather than
  collapsing them into a single boolean. Production pipelines that only care about present-day
  trust SHOULD treat any revoked key as untrusted regardless of timestamp.
- **Re-attestation**: an archival service holding a v0.2-signed (ed25519-only) document
  approaching cryptographic obsolescence MAY re-sign it by appending a new MULTISIG entry under
  a current algorithm (e.g. `"ml-dsa-65"`) whose `signing_body` is the *original* signing body —
  i.e. re-attestation adds a chunk, it does not rewrite history. Readers MUST NOT assume the
  newest signature is the only one that matters; all present, verifiable signatures remain
  meaningful provenance.

### 7.7 Revocation Verification (v1.3, normative)

A **revocation statement** (§6.12) retracts trust in one specific artifact. The statement
binds the artifact by `artifact_digest`:

```
artifact_digest = SHA-256(signing_body)   — hex-encoded; signing_body as defined in §7.2.
For an unsigned document, signing_body is all bytes before the CHECKSUM chunk.
```

This digest is stable under post-signature attachment: adding REVOCATION or TIMESTAMP
chunks, or recomputing CHECKSUM, does not change it.

**Verification procedure.** Given a document and a set of candidate statements (from the
document's REVOCATION chunk and/or a caller-supplied revocation-list file — a JSON object
`{"revocations": [<statement>, ...]}` with `signature` base64-encoded), the verifier:

1. Verifies the document's own signature(s) exactly as in §7.2.
2. For each statement whose `artifact_digest` equals this document's digest:
   - checks that `signer` is one of the document's signers (SIGNATURE or MULTISIG), and
   - verifies the statement's `signature` over the canonical CBOR of the statement
     map without its `signature` field, under `signer`'s key — an ed25519 signature
     for an ed25519 signer; a hybrid signer signs statements with the hybrid
     algorithm instead (§7.9.4), and verifiers apply the full hybrid check there.
   A statement passing both checks is a **valid revocation**. A statement matching the
   digest but failing either check is a **forged revocation**: it MUST be ignored for
   trust purposes, and the verifier SHOULD report that a forgery was seen.
3. Reports a **trust status** distinct from raw signature validity:

   | Trust status   | Meaning                                                        |
   |----------------|----------------------------------------------------------------|
   | `VALID`        | Signature valid; no valid revocation applies                   |
   | `REVOKED`      | Signature cryptographically valid, but a valid revocation applies |
   | `INVALID`      | A present signature fails verification, or the checksum fails  |
   | `UNSIGNED`     | No signature present                                           |
   | `UNVERIFIABLE` | A signature is present under an algorithm this reader cannot check |
   | `UNBOUND`      | Signature cryptographically valid, but the entry uses the unbound hybrid construction (§7.10) and no consumer pin vouches for its key pairing |

   REVOKED MUST NOT be reported as VALID, and MUST NOT be collapsed into INVALID: the
   cryptography is sound; the signer has retracted the artifact.

The `issued_ms` field of a statement is informational only. The verification procedure
performs **no time comparison**: a statement that passes the signer and signature checks
applies regardless of whether its `issued_ms` predates the document's signing or lies in
the future. Verifiers MUST NOT gate a revocation's applicability on `issued_ms` or on
any other clock reading; doing so would let clock skew suppress a legitimate revocation.

Verification is fully offline. Revocations are distributed out-of-band (list files,
archives, the chunk itself); a verifier MUST NOT fetch anything to apply them.

### 7.8 Timestamp Anchoring (v1.3, normative)

A TIMESTAMP chunk (§6.13) carries a TSA countersignature over
`(artifact_digest, time_ms)`, where `artifact_digest` is as defined in §7.7.

- If the chunk is **absent**, the verification report marks the timestamp `absent`.
  This never affects the trust status.
- If the chunk is **present** and the verifier is configured with the TSA's pinned key
  (by `authority`), the verifier checks the countersignature and, when digest and time
  match, marks the timestamp `verified`. A countersignature that fails under the pinned
  key is reported as `unverified` with the failure surfaced — it is not a trust failure
  of the artifact itself.
- If the chunk is **present** but the verifier has no pinned key for that authority, the
  timestamp is reported `unverified` — not a failure.

The token is an ed25519 countersignature so the model is testable end-to-end with a local
test TSA key. Network timestamp protocols (e.g. RFC 3161) are out of scope for v1.3: a
deployment MAY obtain a token by any means, but verification never performs network I/O.

### 7.9 Post-Quantum Hybrid Signing (v1.4, normative)

This section makes the hybrid algorithm of §7.5 (`"ed25519+ml-dsa-65"`)
normative and implementable. It is a **non-breaking** addendum: no
wire-format version bump, no new chunks. Where §7.5 (informational) and
this section differ, this section governs.

#### 7.9.1 Signer encoding (decided)

§7.5 registered the algorithm values but did not say where the ML-DSA-65
public key lives. v1.4 decides this in favour of SPIF's defining property —
self-contained, offline verification with no key lookup:

- A **hybrid** entry's `signer` field is the base64 encoding of the
  concatenated public keys, ed25519 first:
  `base64(ed25519_public_key ‖ ml_dsa_65_public_key)` — 32 + 1952 = 1984
  raw bytes. Hybrid writers MUST use this self-describing form. A verifier
  holding only the artifact MUST be able to verify both components.
- A **PQ-only** entry's `signer` field is the base64 encoding of the raw
  1952-byte ML-DSA-65 public key (§7.9.5).

Measured cost of this encoding (reference implementation, medians of 50):
a hybrid artifact is **+5,925 bytes** over its ed25519-signed equivalent
at any payload size — +3,321 bytes of signature (3373 vs 64) and ~2,604
bytes of base64 key material in `signer`. The delta is constant, not
proportional. The alternative (a short key-id `signer` with out-of-band key
lookup) was rejected for the hybrid form because it costs exactly the
offline property the format exists to provide. Named (non-self-describing)
signer ids remain legal for ed25519 entries, and MAY be used for hybrid
entries only when the verifier is provisioned with the signer's full key
material out-of-band (the `known_keys` mechanism); the self-describing
form is the interoperable default.

#### 7.9.2 Reader gate modes

A verifier selects one of three gate settings. (The v1.4 text named
two modes, with classical as the default. The selection below is the
hardened form implemented after the v1.4 release: the default moved
to the PQ-required policy, and the two v1.4 modes remain available as
explicit selections.)

- **default (PQ-required policy)**: PQ-bearing entries are gated
  exactly as under require_pq. A classical-only (`"ed25519"`) entry
  does NOT satisfy the policy: its signature is still checked — a bad
  signature is INVALID — but a genuine one is reported UNVERIFIABLE,
  never VALID.
- **require_pq**: PQ components are checked strictly, per the table
  below; a classical-only entry is verified classically.
- **classical** (explicit opt-out): PQ components are not checked; a
  hybrid entry is assessed by its ed25519 component, and a PQ-only
  entry is UNVERIFIABLE.

Per signature entry, by `algorithm`, under the two explicit gates:

| `algorithm` | classical | require_pq |
|---|---|---|
| `"ed25519"` | ed25519 verification | ed25519 verification |
| `"ed25519+ml-dsa-65"` | the **ed25519 component** is verified (the §7.5 backward-compatibility rule: classical-only readers treat the document as signed exactly as today) | **both** components MUST verify; failure of either is INVALID |
| `"ml-dsa-65"` | **unverifiable** — an unsupported-algorithm status | ML-DSA-65 verification (for readers with an ML-DSA implementation) |

Under the default policy, the require_pq column applies to the
`"ed25519+ml-dsa-65"` and `"ml-dsa-65"` rows; the `"ed25519"` row is
replaced by the default-policy rule above (genuine → UNVERIFIABLE,
bad → INVALID).

Rules that apply under every gate setting:

- A hybrid entry whose `signature` is not exactly 3373 bytes is malformed
  and MUST be reported **INVALID** under every gate setting: it does not carry the
  registered components in the registered shape, so there is no classical
  component to fall back to. (An ed25519-only signature relabelled
  `"ed25519+ml-dsa-65"` is exactly this case.)
- A PQ-only entry is **invisible, not invalid**, to a classical reader:
  it MUST be surfaced as an unsupported-algorithm status — `UNVERIFIABLE`
  in the §7.7 trust taxonomy — never INVALID and never VALID. A document
  whose only signature is PQ-only is therefore UNVERIFIABLE (not
  UNSIGNED, not INVALID) to a classical verifier.
- A require_pq reader **without** an ML-DSA-65 implementation reports PQ
  entries UNVERIFIABLE. It MUST NOT silently degrade a require_pq request
  to classical treatment: an operator who asked for PQ assurance gets an
  explicit "cannot check", never a quiet classical pass.
- MULTISIG entries are assessed per entry under the same table; the
  document-level outcome follows the verifier's existing aggregation
  (any INVALID entry poisons the result; otherwise any UNVERIFIABLE
  entry makes it UNVERIFIABLE).

**Consumer pins.** A verifier MAY supply two consumer pins,
`expected_signer` and `expected_algorithm`. When a pin is supplied,
EVERY signature entry must match it: an entry whose `algorithm`
label differs from `expected_algorithm`, or whose signer does not
match `expected_signer`, is INVALID. The signer pin uses the
signer-id identity of §7.9.1; for a hybrid entry the pin covers
BOTH key components, so a composite key assembled from one signer's
ed25519 component and another signer's ML-DSA-65 component matches
neither signer's pin. Pins are opt-in: with no pin supplied, no pin
is applied, and gate behaviour is exactly as above.

**Documented behaviour of the reader surfaces.** Two behaviours of
the reference surfaces are deliberate, and are recorded here so they
are not mistaken for gate semantics:

- The reader's boolean surface (`SPIFReader.verify_signature`)
  verifies classical (`"ed25519"`) entries classically under *every*
  gate setting, including the default: the gate governs PQ-bearing
  entries, and a genuine classical-only artifact returns True. The
  default policy's refusal of classical-only artifacts
  (UNVERIFIABLE) is a trust-layer status; the boolean surface has no
  UNVERIFIABLE outcome. A consumer who needs the policy enforced
  must consume the trust layer (or the CLI), not the boolean reader.
- On the trust layer, an explicit `require_pq=True` selection is
  *not* the default policy: it applies the require_pq column of the
  table above, under which a genuine classical-only entry verifies
  classically and is VALID. Only the defaulted selection (no gate
  argument) applies the PQ-required policy to classical-only
  entries. A consumer passing `require_pq=True` expecting maximal
  strictness gets strictly less than the default for classical-only
  artifacts.

#### 7.9.3 Hybrid key management

- A hybrid signer is **one identity with two key components**. Keystores
  bind both public keys under the single signer id; there is no separate
  identity for the ML-DSA component.
- Key-level revocation (§7.4 lists, keystore revocation) names the signer
  id and therefore revokes the whole hybrid identity at once. There is no
  component-level revocation in v1.4: a compromised component compromises
  the signer.
- A rotation record (§7.4 ceremony) for a hybrid signer MUST carry proofs
  from **both** components of the old keypair and counter-proofs from
  **both** components of the new keypair, over the same rotation payload
  an ed25519 rotation uses. A rotation proven by only one component is
  not a hybrid rotation and MUST NOT be honoured as one.
- ML-DSA-65 secret keys are 4032 raw bytes. v1.4 defines **no** mnemonic
  or passphrase derivation for them; they are generated randomly and
  stored as opaque key material. (The ed25519 component MAY still be
  mnemonic-derived exactly as in §7.4 — the two components have
  independent generation stories under one identity.)

#### 7.9.4 Revocation statements by hybrid signers

A revocation statement (§7.7) is signed with the issuing signer's own
algorithm, over the same canonical-CBOR statement body §7.7 defines:

- An ed25519 signer signs statements with ed25519 (the §7.7 baseline).
- A **hybrid signer MUST sign statements with the hybrid algorithm**: the
  statement's `signature` is the 3373-byte concatenation (ed25519 first)
  over the statement body, and verifiers MUST apply the full hybrid check
  (both components, as in require_pq) before honouring the statement. An
  ed25519-only statement signature offered for a hybrid signer is a
  forgery under §7.7's rules: ignored for trust, reported as forged.
- The statement's `signer` field is the signer's id exactly as it appears
  in the artifact's signature entry (for hybrid signers, the §7.9.1
  self-describing form), so the §7.7 signer-match check is unchanged.

#### 7.9.5 Scope: PQ-only signing

PQ-only signing is implemented. A writer MAY emit `"ml-dsa-65"`
(PQ-only) primary signatures: the reference implementation's
`sign_document_pq_only` produces them with the §7.9.1 self-describing
signer form (the base64 raw ML-DSA-65 public key), and readers treat
such entries per §7.9.2. (The v1.4 text held PQ-only signing
spec-only — writers were told not to emit `"ml-dsa-65"` signatures;
that restriction is lifted.) The §7.6 re-attestation flow
(appending a PQ MULTISIG entry to a historical document) remains
guidance, not implemented behaviour.

#### 7.9.6 Application profiles: clinical governance

The clinical-governance application profile (the reference
implementation's `spif.governance`) carries one signed event per
document and verifies events against a keystore of registered actor
keys. The profile was originally classical-only; this subsection
brings it under this section. A governance event is an ordinary SPIF
document, and no wire-format change is involved.

- **Signing.** A governance writer MAY sign an event classically
  (`sign_event`, an `"ed25519"` entry) or with the hybrid algorithm
  (`sign_event_hybrid`, an `"ed25519+ml-dsa-65"` entry whose two
  components cover the same §7.2 signing body, exactly as
  `sign_document_hybrid` produces for documents). A hybrid governance
  entry is emitted under the actor's registered signer id: the
  verifier resolves the signer's hybrid public keys from the
  keystore's §7.9.3 entry for that id, so governance events keep
  their short actor ids in place of the §7.9.1 self-describing form.
- **Gate.** `verify_event` (and `verify_chain`, per event) applies
  the §7.9.2 gate with the same tri-state selection as the document
  surfaces: the default is the PQ-required policy — a genuine
  classical-only governance event does NOT satisfy it and is refused
  (reported invalid with reason `pq_required`; a bad signature is
  still reported `invalid_signature`) — `require_pq=True` selects
  the §7.9.2 gate (a classical entry is verified classically), and
  `require_pq=False` is the explicit classical opt-out, preserving
  the profile's pre-hardening behaviour. One profile-specific rule:
  the governance keystore verifier is strict for hybrid entries
  under every gate setting — both components are always verified —
  because the keystore has no gate modes (§7.9.3); the gate selects
  the treatment of classical-only entries only.
- **Pins.** `verify_event` accepts the §7.9.2 consumer pins
  `expected_signer` and `expected_signers`, under the same identity
  rule as the document surfaces: a pin matches the attesting signer
  by signer id or by resolved key material — for a hybrid signer,
  the material of BOTH components, provisioned from the keystore's
  registered entries — so a composite key assembled from one
  signer's ed25519 component and another's ML-DSA-65 component
  matches neither signer's pin. A governance event has exactly one
  attesting entry, so the set pin holds exactly when the pinned set
  contains exactly that signer. When both pins are supplied, both
  are enforced. A pin failure is reported with reason
  `expected_signer_mismatch`.

### 7.10 Signer Binding for Hybrid Entries (v1.5, normative)

The hybrid construction of §7.9 signs both components over the bare signing
body, and verification is positional against the signer field: nothing in an
unbound entry's components commits to the *pairing* of the two public keys. A
composite signer field assembled from one signer's ed25519 half and another
signer's ML-DSA-65 half therefore verifies wherever the components do — the
cross-key splice (SPIF-HYBRID-CROSSKEY-SPLICE-001). Consumer pins (§7.9.2)
close the splice only for consumers who pin. This section defines the
**bound** hybrid construction, in which each component signs a transcript
that commits to both public keys, and the verdict rules for the legacy
**unbound** construction. It is a non-breaking addendum: no wire-format
version bump, no new chunks, and the signer encoding is unchanged.

#### 7.10.1 The bound construction and its algorithm id

- A bound hybrid entry carries algorithm `"ed25519+ml-dsa-65-bound"`. The
  signer field is the §7.9.1 self-describing form, unchanged; the signature
  is the same 3373-byte concatenation (ed25519 component first).
- Each component signs the **binding transcript**, not the bare signing
  body:

```
binding_transcript = "SPIF-HYBRID-BIND-1" || ed25519_public_key
                     || ml_dsa_65_public_key || signing_body
ed25519_component  = ed25519_sign(ed25519_private_key, binding_transcript)
ml_dsa_component   = ml_dsa_65_sign(ml_dsa_secret_key, binding_transcript)
signature          = ed25519_component || ml_dsa_component
```

- **Framing (pinned).** The domain separator is exactly the 18 ASCII bytes
  `SPIF-HYBRID-BIND-1` — no length prefix, no terminator. It is followed by
  the ed25519 public key (exactly 32 bytes) and the ML-DSA-65 public key
  (exactly 1952 bytes), then the complete signing body. The framing is
  unambiguous because both key fields have the fixed lengths registered for
  this algorithm: a reader takes them at fixed offsets and the signing body
  is the remainder. Any future change to a component's key length requires
  a new separator version **and** a new algorithm id; implementations MUST
  NOT reinterpret this transcript under different lengths.
- The keys in the transcript are the **resolved** key material — the
  material verification itself resolves for the entry (the §7.9.1
  self-describing form, or the caller's `known_keys` provisioning). The
  named-id form therefore binds identically to the self-describing form:
  the same signer id provisioned with different material produces a
  different transcript. A consequence, stricter than for unbound entries: a
  bound entry cannot be verified **at all** without its resolved key
  material — both components cover the transcript, so there is no component
  left to check — and without the material the entry is UNVERIFIABLE.
- Bound and unbound entries MAY coexist in one MULTISIG; each entry is
  assessed under its own construction, and §7.10.2 aggregation applies.

#### 7.10.2 Verdict rules

**Bound entries** are assessed exactly as hybrid entries under the §7.9.2
gate table, with both components verified against the binding transcript in
place of the bare body. A bound entry earns VALID unpinned under every gate
setting where its checked components verify (under the classical gate, the
ed25519 component over the transcript). A wrong-length signature is
malformed and INVALID under every gate setting, as in §7.9.2. No component
produced for one key pairing verifies under any other pairing: re-stapling
or lifting components across signer fields fails both legs.

**Unbound entries** (`"ed25519+ml-dsa-65"`) keep their §7.9.2 component
rules, with one addition — the **binding cap**:

- When a consumer **pins** the entry's signer — `expected_signer` matching
  the entry, or the entry's membership in an exactly-matching
  `expected_signers` set — the entry is assessed exactly as before this
  section: the pin already proves the pairing the consumer cares about.
  Key provisioning (`known_keys`) is resolution, not pinning, and does not
  lift the cap.
- When **no pin** matches the entry and the entry's checked components
  verify under the gate in force, the entry's status is **UNBOUND** — the
  §7.7 trust-taxonomy status — under **every** gate setting (default
  policy, require_pq, and classical alike). Its components did verify; what
  is missing is the binding. A component failure is still INVALID, and an
  entry whose components cannot be checked is still UNVERIFIABLE: the cap
  is reached only on cryptographic success.
- Under the PQ gates (the default policy and require_pq) an unbound entry
  therefore never earns VALID unpinned; under the explicit classical gate
  it remains acceptable indefinitely at the capped status — the §7.5
  backward-compatibility contract, with the cap keeping the status honest.

**Aggregation.** Document-level outcomes follow §7.9.2's aggregation with
UNBOUND inserted: any INVALID entry makes the document INVALID; otherwise
any UNVERIFIABLE entry makes it UNVERIFIABLE; otherwise any UNBOUND entry
makes it UNBOUND; otherwise VALID. `signature_status` remains the
cryptographic axis: an unbound entry's signature is cryptographically
valid, so a document whose entries all verify but include capped entries
reports `signature_status` "valid" with `trust_status` UNBOUND — the same
separation §7.7 already draws for REVOKED. A valid revocation (§7.7)
applies to an unbound artifact exactly as to a valid one: `trust_status`
is REVOKED when a valid revocation applies and the status would otherwise
be VALID or UNBOUND; consumers that explicitly accept UNBOUND MUST consult
the report's applied-revocations list as well. The revocation-source
fail-closed rule is unchanged and takes precedence: when an explicitly
supplied revocation source cannot be loaded, the status is UNVERIFIABLE,
never VALID or UNBOUND.

**Statement scope.** The binding is defined for document signature entries
only. Revocation statements (§7.7, §7.9.4) have no bound construction in
this version: a hybrid signer's statement keeps the unbound construction,
and statement authority is assessed as a cryptographic check of the
signer's attestation, without the cap and without this section's gate
rule — a statement's signer set is matched exactly (§7.9.4), and a spliced
statement is authoritative only against artifacts whose signer set
contains the spliced identity. Rotation records (§7.9.3) are likewise
unchanged: the rotation payload already commits to both full signer ids.

**Surface notes.**

- Status surfaces (the §7.7 trust report, the CLI's verdicts) express
  UNBOUND. Bool/raise surfaces (`SPIFReader.verify_signature`) report
  cryptographic validity under the gate in force: an unbound entry whose
  checked components verify is verified there, and a bound entry is
  verified over its transcript. Consumers who need the cap MUST use a
  status surface. (Existing pinned consumers that compose the bool surface
  with their own exact signer-id check — the pattern the §7.9.2 pinning
  contract was written for — are unaffected: the cap changes no verdict
  they can observe.)
- The keystore verifier is a provisioned, strict surface: entries are
  verified against stored key material (both components, as today), bound
  entries over the transcript. Registration is the pairing attestation
  there, so no cap applies.
- Readers that predate this section meet the bound algorithm id as an
  unknown algorithm: UNVERIFIABLE — invisible, not invalid (the §7.9.2
  PQ-only pattern). The §7.5 classical-reader partial-verification property
  is therefore lost for bound artifacts; that is the accepted price of the
  discriminator.

---

## 8. Content Identity

`content_id()` returns a stable, content-addressed ID for a document:

```
content_id = SHA-256(canonical_CBOR({
  "payload":    [Node...],
  "trace":      [TraceStep...],
  "provenance": Provenance | null
}))
```

This hash is **independent** of: framing bytes, signatures, embeddings, alternatives, delta, and compression. Two documents with identical semantic content but different signatures produce the same `content_id`.

`canonical_CBOR` here means the canonical rule of the document's wire version (§4.1): at `0x03` the deterministic encoding, at `0x01`/`0x02` the legacy encoding. A document's `content_id` is therefore stable for that document, but the same logical content carried at two different wire versions has two different `content_id` values — the version is part of the identity, exactly as it is part of the bytes.

Use `content_id()` to populate `Provenance.context_ref` for multi-turn conversation chaining:

```python
response2 = adapter.complete("follow-up", context=response1)
# response2.provenance.context_ref == response1.content_id()
```

### 8.1 Cross-Document NodeRef (v1.2, informational)

`Provenance.context_ref` chains documents at the whole-document level. Multi-agent pipelines
often need to reference a specific *node* inside another agent's document — e.g. "this claim
was derived from node `n7` of the upstream retrieval agent's output" — rather than the document
as a whole.

NodeRef (tag `1001`, §4.2) values MAY use an extended, still-plain-CBOR-text-string form to
point outside the current document:

```
"n1"                                        — in-document reference (existing v0.2 behavior)
"spif:sha256:<content_id>#<node_id>"        — cross-document reference (v1.2)
```

Readers that do not implement cross-document resolution MUST treat a `spif:` prefixed NodeRef
as an opaque string (per the general unknown-tag-content forward-compatibility rule) rather than
attempting to resolve it as a local node ID. A reader that does resolve it SHOULD verify the
referenced document's `content_id()` matches `<content_id>` before trusting the linked node,
so provenance composes across a chain of signed documents without re-embedding upstream payloads.

**Resolution policy (v1.3, normative).** Verification NEVER performs network access to
resolve a cross-document reference. References resolve only from a **local bundle**:
a set of documents the caller supplies alongside the document under verification. For
each cross-document NodeRef, the verification report carries one of:

- `resolved` — the bundle contains a document whose `content_id()` equals `<content_id>`
  and which contains a node with id `<node_id>`;
- `unresolved` — no such document/node is in the bundle.

An `unresolved` reference is reported explicitly; it is never a silent pass and never a
failure of the referring document's own signature or trust status. Local (non-`spif:`)
references are reported as `local` and are validated by the usual payload-DAG rules;
cross-document references are exempt from the local dangling-reference check.

Resolution is by **content identity only**: it binds the exact referenced `<content_id>`
and node id, and does not consult the referenced document's own trust status — a bundle
copy of the exact upstream document resolves the reference even if that copy is itself
revoked or unsigned. A trust-aware resolution mode (for example, requiring the
referenced document to report `VALID`) is out of scope for v1.3.

---

## 9. Compression

### 9.1 zlib (`FLAG_COMPRESSED`, `flags2 & 0x01`)

When `FLAG_COMPRESSED` is set in the HEADER chunk:

- The SEMANTIC, TRACE, PAYLOAD, ALTS, and DELTA chunk payloads are zlib-compressed (RFC 1950, level 9)
- HEADER, PROVENANCE, TASK, SIGNATURE, MULTISIG, REVOCATION, TIMESTAMP, and CHECKSUM are **never compressed**
- The `payload_length` field in each chunk header is the **compressed** length
- The SHA-256 checksum covers compressed payloads — readers verify before decompressing
- Readers auto-detect compression from `flags2`; callers do not need to signal it

Typical compression ratios: 40–70% reduction for large payloads, up to 93% for embedding-heavy documents with large semantic layers.

### 9.2 zstd (`FLAG_ZSTD`, `flags2 & 0x02`) — v1.1

When `FLAG_ZSTD` is set (and `FLAG_COMPRESSED` is not), the same set of chunk payloads are compressed with Zstandard (RFC 8878) at level 10. The same framing rules apply. Readers that encounter `FLAG_ZSTD` but do not have the `zstandard` library available MUST raise `SPIFFormatError` with a message indicating the missing dependency.

`FLAG_COMPRESSED` and `FLAG_ZSTD` MUST NOT both be set. Writers MUST set exactly one or neither.

---

## 10. Streaming Protocol (SSPIF)

When `FLAG_STREAMING` is set (`flags & 0b10000000`), the document was emitted token-by-token. A non-resumed streaming document is a **valid SPIF document** — any v0.2 reader can parse it by skipping unknown chunks (`0x10`, `0x12`) and processing PAYLOAD + CHECKSUM normally. A **resumed** stream is the deliberate exception: its CHECKSUM is chained to the original stream's confirmed prefix bytes (§10.5), so a standalone reader MUST fail it with a checksum mismatch; it verifies only for a stream reader holding both the consumer's resume token and the prefix bytes themselves.

### 10.1 Stream Wire Format

```
MAGIC + VERSION + FLAGS(|FLAG_STREAMING)
HEADER chunk
[PROVENANCE chunk]
[STREAM_RESUME chunk]       ← present only when resuming a dropped stream
PARTIAL_TEXT chunk...       ← one per token/fragment, seq starting at 0
PAYLOAD chunk
[TRACE / ALTS / DELTA chunks]
[SIGNATURE / MULTISIG chunks]
CHECKSUM chunk
```

### 10.2 PARTIAL_TEXT Chunk (`0x10`)

One chunk per generated token or text fragment:

```
{
  "node_id": text    — which payload node this fragment belongs to
  "seq":     uint32  — monotonically increasing, starting at 0; gaps allowed after resume
  "text":    text    — the text fragment
}
```

### 10.3 STREAM_RESUME Chunk (`0x12`)

Present only when a producer resumes a dropped connection. Emitted immediately after HEADER (and optional PROVENANCE):

```
{
  "seq":       uint32  — number of PARTIAL_TEXT chunks already confirmed by the consumer
  "body_hash": bytes   — SHA-256 of all stream bytes the consumer confirmed receiving
}
```

The PARTIAL_TEXT chunks that follow MUST start at `seq` (i.e. tokens 0 through `seq - 1` are not re-sent).

### 10.4 Resume Token Format

A resume token is a base64url string encoding 36 raw bytes:

```
bytes[0:4]  = seq (uint32, big-endian)
bytes[4:36] = SHA-256 of all stream bytes confirmed received
```

Example: after confirming `seq=3` tokens from a stream, the consumer computes a 36-byte token and base64url-encodes it (always exactly 48 characters, no padding).

### 10.5 Resume Protocol

1. Consumer calls `writer.resume_token()` after each received token and stores the result. The consumer also retains the **prefix bytes** — every stream byte the token's hash covers. A resume token is an **identifier** for a position in a stream, not a capability: possession of the token alone authorizes nothing and verifies nothing.
2. On reconnect, consumer sends the stored token to the producer out of band.
3. Producer creates `SPIFStreamWriter(resume_from=token, resume_prefix_bytes=prefix)` and calls `open()`, which emits a STREAM_RESUME chunk. The prefix bytes are REQUIRED: a writer MUST refuse to produce a resumed stream from a token alone, and MUST refuse unless SHA-256 of the supplied prefix bytes equals the token's `body_hash`.
4. Producer replays all tokens from index 0. `partial_text()` silently drops tokens whose seq is below the confirmed resume seq.
5. The resumed stream's CHECKSUM is **chained to the prefix bytes**: `SHA-256("SPIF-RESUME-CHAIN-1" ‖ u64be(len(prefix)) ‖ prefix ‖ u64be(len(body)) ‖ body)`, where `prefix` is the original stream's confirmed prefix bytes — exactly the bytes the token's `body_hash` hashes — and `body` is every byte the resumed stream emits before the CHECKSUM chunk. The domain tag and the two length prefixes make the (prefix, body) split unambiguous: no different split of the same bytes produces the same hash input, and the chain digest is not the plain checksum of any byte string.
6. A stream reader verifies the chain only when it holds **both** the consumer's token and the prefix bytes: the STREAM_RESUME chunk MUST match the token exactly, SHA-256 of the held prefix bytes MUST equal the chunk's `body_hash`, and the CHECKSUM MUST equal the step-5 chain computed from the held bytes — never from a hash the stream or the token merely claims. A reader holding a token but no prefix bytes MUST fail the stream; a resumed stream MUST NOT be verified from a token alone.
7. The resulting byte stream is **not** a standalone-readable SPIF document: a reader without the prefix bytes MUST fail it with a checksum mismatch (fail closed). This is deliberate — the binding in step 5 is exactly what a byte-less reader cannot check.
8. The chained construction specified by earlier editions of this section, `SHA-256(body_hash ‖ resumed bytes)`, is superseded by step 5 and MUST NOT be accepted. It chained from a hash that travels inside the token in plain form, so any holder of a copied token could chain an unrelated stream to that token (SPIF-STREAM-RESUME-CROSSSTREAM-001). Resumed streams are ephemeral, in-session artifacts with no stored corpus to migrate; there is no legacy gate for the superseded construction.

### 10.6 Stream Reader Events

| Event type      | Fields           | When emitted                                          |
|-----------------|------------------|-------------------------------------------------------|
| `"opened"`      | —                | Magic and header successfully parsed                  |
| `"resumed"`     | `seq`, `resume_token` | STREAM_RESUME chunk received                  |
| `"partial_text"`| `text`, `seq`, `node_id` | PARTIAL_TEXT chunk received                |
| `"verified"`    | `document`       | CHECKSUM verified; full SPIFDocument available        |
| `"error"`       | `error`          | Unrecoverable parse or integrity failure              |

After `"verified"` or `"error"`, further `feed()` calls return empty lists.

---

## 11. Version Negotiation

| Version | Changes from prior                                               |
|---------|------------------------------------------------------------------|
| `0x01`  | Initial: HEADER, PROVENANCE, SEMANTIC, TRACE, PAYLOAD, ALTS, DELTA, CHECKSUM |
| `0x02`  | SIGNATURE, MULTISIG; `flags2` in HEADER; Distribution `semantics`; FLAG_STREAMING; PARTIAL_TEXT, STREAM_RESUME; zlib compression; NODE_TOOL_CALL, NODE_TOOL_RESULT; content_id |
| v1.1†  | CHUNK_TASK (`0x09`); FLAG_ZSTD (`flags2 & 0x02`); FLAG_HAS_TASK (`flags2 & 0x04`); Provenance `attempt`/`task_id`; NODE_TOOL_RESULT `error_type`/`error_code`/`latency_ms` |
| v1.2‡  | REVOCATION chunk (`0x0A`); `Signature.algorithm` values `"ml-dsa-65"` and `"ed25519+ml-dsa-65"` for post-quantum/hybrid signing (§7.5); timestamp-bound key revocation (§7.6); cross-document NodeRef via `spif:sha256:<content_id>#<node_id>` (§8.1) |
| v1.3§  | Signed revocation statements in REVOCATION chunk (`0x0B`) with the REVOKED trust status (§6.12, §7.7); TIMESTAMP anchor chunk (`0x0C`) with TSA countersignatures (§6.13, §7.8); offline bundle-only cross-document resolution with explicit UNRESOLVED reporting (§8.1); chunk registry correction (`0x0A` = ROLES, as implemented since v1.1); conformance kit in `vectors/` |
| v1.4¶  | Hybrid post-quantum signing made normative and implemented (§7.9): self-describing signer encoding for `"ed25519+ml-dsa-65"` (both public keys in `signer`); reader gate modes classical / require_pq; PQ-only entries report UNVERIFIABLE ("invisible, not invalid") to classical readers; hybrid key management and hybrid-signed revocation statements (§7.9.3–§7.9.4); PQ-only signing remains spec-only (§7.9.5) |

† v1.1 additions are backward-compatible extensions to wire format `0x02`. Old readers skip CHUNK_TASK and ignore unknown CBOR keys per the forward-compatibility rules.

‡ v1.2 is an **informational, non-breaking** addendum: no wire-format version bump, no required chunks, no change to existing chunk semantics. Every addition is opt-in and degrades gracefully on older readers per §3.1 (unknown chunks skipped) and §7.2 (unknown `algorithm` values treated as unverifiable, not invalid).

§ v1.3 is a **normative, non-breaking** addendum: no wire-format version bump. The v1.2 revocation sketch (§7.6) is superseded by §7.7; the chunk registry is corrected to match the implementations (`0x0A` = ROLES). New chunks degrade gracefully on older readers per §3.1.

¶ v1.4 is a **normative, non-breaking** addendum: no wire-format version bump. Hybrid signing (§7.5, informational in v1.2) becomes implemented and normative (§7.9); PQ-only signing remains spec-only. Older readers degrade gracefully: a classical reader verifies the ed25519 component of a hybrid entry and reports PQ-only entries as unverifiable per §7.9.2.

Readers MUST support both versions. Writers SHOULD emit version `0x02`.

For v0.1 documents, readers MUST default `Distribution.semantics` to `"epistemic"` when the field is absent.

---

## 12. Conformance

### 12.1 Reader MUST

- Validate magic bytes; raise `SPIFMagicError` on mismatch
- Validate version byte; raise `SPIFVersionError` for unsupported versions
- Skip unknown chunk types without error
- Verify SHA-256 checksum; raise `SPIFChecksumError` on mismatch
- Resolve CBOR tags 1000, 1001, 1002 to their typed representations
- Accept both canonical and non-canonical CBOR

### 12.2 Reader SHOULD

- Support `require_signature=True` mode rejecting unsigned documents
- Honour `SPIF_REQUIRE_SIGNATURE=1` environment variable
- Validate PAYLOAD contains at least one node
- Validate the trace DAG is acyclic

### 12.3 Reader MAY

- Emit a `UserWarning` (not an error) for unknown `Distribution.semantics` values
- Cache documents by `content_id()`
- Accept v0.1 documents without `flags2` or `semantics` fields

### 12.4 Writer MUST

- Emit magic bytes exactly as specified
- Emit FORMAT_VERSION `0x02`
- Emit HEADER as the first chunk
- Emit PAYLOAD with at least one node
- Emit CHECKSUM as the last chunk
- Use canonical CBOR for all chunks when a signature is present
- Not emit SIGNATURE/MULTISIG after CHECKSUM

### 12.5 Writer SHOULD

- Populate PROVENANCE for AI-generated documents
- Set `FLAG_COMPRESSED` in `flags2` when compression is enabled
- Use known `Distribution.semantics` values

---

## 13. MIME Type and File Association

**MIME type:** `application/x-spif`  
**File extension:** `.spif`  
**Magic bytes:** `\x89SPIF\r\n\x1a\n`

HTTP responses serving SPIF documents SHOULD include:

```http
Content-Type: application/x-spif
```

---

## 14. Reference Implementations

| Language   | Location              | Status   |
|------------|-----------------------|----------|
| Python     | `spif-py/`             | Complete (alpha package) |
| Rust       | `spif-rust/`          | Complete |

The Python implementation is authoritative for format questions. Rust is
validated against the Python-generated compatibility fixtures for
v0.2 read/write/streaming/signature interoperability. When implementations
disagree on behavior, Python is correct.

### 14.1 Test Vectors

The conformance kit in `vectors/` (repo root) is the normative cross-implementation
test set for the v1.3 trust layer: numbered cases with expected verification outcomes,
a deterministic builder (`build_vectors.py`), and a runner (`run_conformance.py`) that
any implementation can execute.

The Python test suite (`spif-py/tests/`) serves as executable format tests:

| File                       | Coverage                                              |
|----------------------------|-------------------------------------------------------|
| `test_roundtrip.py`        | Encode/decode parity for all chunk types and options  |
| `test_security.py`         | Tamper detection, signature verification              |
| `test_streaming.py`        | SSPIF protocol including resume (44 tests)            |
| `test_keystore.py`         | Key management and revocation                         |
| `test_fuzz.py`             | Property-based tests via Hypothesis                   |

---

## Appendix A: Minimal Document Example

Binary layout of the smallest valid SPIF document (unsigned, no provenance, one node):

```
89 53 50 49 46 0D 0A 1A 0A   -- magic: \x89SPIF\r\n\x1a\n
02                            -- version 0x02
00                            -- flags: no optional layers
00 <4-byte len> <CBOR map>   -- HEADER chunk
04 <4-byte len> <CBOR array> -- PAYLOAD chunk
FF 00 00 00 20 <32 bytes>    -- CHECKSUM chunk (type=0xFF, length=32, SHA-256)
```

The PAYLOAD CBOR array contains one map:

```
[{
  "id":         "n1",
  "type":       "fact",
  "value":      "Paris",
  "confidence": tag(1000, {
                  "mean": 0.99, "var": 0.01,
                  "shape": "point", "semantics": "epistemic"
                }),
  "refs":       []
}]
```

---

## Appendix B: Changelog

**Post-v1.5 hardening addenda** (landed additively after implementation
release 1.4.3; no version renumber — this entry is the bookkeeping record
of the convention that post-1.4.3 additions land additively, in place,
until a future renumber is declared):
- §7.9.2 gate hardened in place: the two v1.4 modes became a tri-state
  selection — the default moved to the PQ-required policy (a genuine
  classical-only entry is UNVERIFIABLE, never VALID) — and consumer pins
  (`expected_signer` / `expected_algorithm`) were added. The section text
  records the change; the v1.4 entry below describes the original
  two-mode form as released
- §7.9.5: PQ-only signing implemented (`sign_document_pq_only`); the
  v1.4 spec-only restriction on `"ml-dsa-65"` signatures is lifted
- §7.9.6 (new): the clinical-governance profile is brought under §7.9 —
  hybrid governance events (`sign_event_hybrid`), the §7.9.2 tri-state
  gate in `verify_event` / `verify_chain`, and consumer pins
- §7.10: signer binding — recorded in the v1.5 entry below as that
  addendum shipped; listed here so the hardening set is complete in one
  place
- §7.11: the agent provenance profile (run/segment records, delegation
  certificates, chain verification) lives as a draft amendment in
  `docs/PROVENANCE-PROFILE.md`, implemented by both reference
  implementations; it is not yet folded into this document
- §10.5: the resume checksum chain is rebound from the token's
  `body_hash` to the confirmed prefix bytes themselves
  (`"SPIF-RESUME-CHAIN-1"` framed construction, §10.5 step 5);
  producing or verifying a resumed stream now requires the prefix
  bytes, a resume token is an identifier rather than a capability,
  and the superseded `SHA-256(body_hash ‖ resumed bytes)` construction
  fails closed with no legacy gate
  (SPIF-STREAM-RESUME-CROSSSTREAM-001); conformance kit cases 57–61
- No wire-format version bump in any of the above; the specification
  version line is unchanged

**v2.0** (breaking wire change, see §2.2 and §4.1):
- Wire format version `0x03`: canonical CBOR converges to IETF deterministic
  serialization (draft-ietf-cbor-serialization) — writers emit deterministic
  form for every chunk, signed or unsigned; readers enforce the full
  deterministic form (bytewise key order, shortest-form floats, minimal
  bignums) on signed `0x03` documents
- The canonical rule is per wire version: `0x01`/`0x02` documents keep the
  legacy rule and verify exactly as written; `content_id` is computed under
  the document version's rule (§8)
- Signed statement payloads (revocation, timestamp, key rotation) use the
  same deterministic encoding
- No chunk types, fields, or semantics change; old readers reject `0x03`
  documents with a version error rather than misreading them
- Migration plan: `docs/CBOR-DETERMINISTIC-MIGRATION.md`

**v1.5** (normative addendum, see §7.10):
- Signer binding for hybrid entries: new algorithm id
  `"ed25519+ml-dsa-65-bound"`; both components sign the domain-separated
  transcript `"SPIF-HYBRID-BIND-1"` || ed25519 public key || ML-DSA-65
  public key || signing body, committing each component to the resolved
  key pairing — components re-stapled or lifted across signer fields fail
  both legs (SPIF-HYBRID-CROSSKEY-SPLICE-001)
- New trust status UNBOUND (§7.7): an unbound-construction hybrid entry
  whose components verify earns UNBOUND, not VALID, when no consumer pin
  matches it — under every gate setting. Pinned verification of unbound
  entries is unchanged; under the PQ gates an unbound entry never earns
  VALID unpinned, and under the explicit classical gate it remains
  acceptable indefinitely at the capped status
- Revocation statements and rotation records are unchanged (documents-only
  scope); bool/raise reader surfaces keep reporting cryptographic
  validity — the cap lives on status surfaces
- Conformance kit grows to 38 cases (bound-construction cases 35–38)
- No wire-format version bump; bound artifacts are UNVERIFIABLE (not
  INVALID) to pre-v1.5 readers

**v1.4** (normative addendum, see §7.9):
- Hybrid post-quantum signing (`"ed25519+ml-dsa-65"`, §7.5) is now normative and
  implemented; the signer encoding is decided: both public keys embedded in
  `signer` (base64 of ed25519 ‖ ML-DSA-65, 1984 raw bytes), preserving
  self-contained offline verification at a measured +5,925 bytes per artifact
- Reader gate modes: classical (default; ed25519 component of a hybrid entry)
  and require_pq (both components MUST verify); a hybrid entry with a
  wrong-length signature is INVALID in both modes
- PQ-only (`"ml-dsa-65"`) entries are UNVERIFIABLE — "invisible, not invalid" —
  to classical readers, never INVALID and never VALID; PQ-only *signing*
  remains spec-only in v1.4
- Hybrid key management: one signer identity over two key components,
  whole-identity revocation, dual-component rotation proofs; no mnemonic
  derivation for ML-DSA secret keys
- Revocation statements by a hybrid signer are hybrid-signed and verified
  with the full hybrid check; an ed25519-only statement from a hybrid
  signer is a forgery
- Conformance kit grows to 15 cases (hybrid cases 12–15 promoted from the
  Phase D spike)
- Implementation versions aligned to 1.4.0 (Python, Rust)
- No wire-format version bump; fully backward-compatible with v0.2/v1.1 readers

**v1.3** (normative addendum, see §6.12, §6.13, §7.7, §7.8, §8.1):
- Signed revocation statements (REVOCATION `0x0B`): signer-issued, digest-bound, with the
  distinct REVOKED trust status; forged statements are flagged and ignored
- TIMESTAMP anchor chunk (`0x0C`): TSA ed25519 countersignature over (artifact digest, time);
  verified / unverified / absent reporting, absence never invalidates
- Cross-document resolution policy: local-bundle only, never network; per-reference
  resolved / unresolved reporting
- Chunk registry correction: `0x0A` is ROLES (as implemented since v1.1); the v1.2
  revocation sketch at `0x0A` was never implemented and is superseded
- Conformance kit (`vectors/`) with deterministic vectors and a runner
- Implementation versions aligned to 1.3.0 (Python, Rust)
- Post-quantum signatures (§7.5) remain spec-only in both implementations; implementation
  is the next rung (see `docs/UPGRADE_PLAN.md`)
- No wire-format version bump; fully backward-compatible with v0.2/v1.1 readers

**v1.2** (informational addendum, see §7.5, §7.6, §8.1):
- `Signature.algorithm` values `"ml-dsa-65"` (FIPS 204 post-quantum) and `"ed25519+ml-dsa-65"` (hybrid)
- REVOCATION chunk (`0x0A`) for timestamp-bound key revocation records
- Re-attestation guidance for extending trust in older documents via additional MULTISIG entries
- Cross-document NodeRef form `spif:sha256:<content_id>#<node_id>` for multi-agent provenance chains that span documents
- No wire-format version bump; fully backward-compatible with v0.2/v1.1 readers

**v0.2** (current):
- SIGNATURE (`0x07`) and MULTISIG (`0x08`) chunks for ed25519 authentication
- `flags2` extended flags field in HEADER chunk
- `FLAG_COMPRESSED` (`flags2 & 0x01`) for zlib payload compression
- `semantics` field added to Distribution; four standard vocabulary values
- `FLAG_STREAMING` and PARTIAL_TEXT (`0x10`) for token-streaming
- STREAM_RESUME (`0x12`) for connection resumption with resume tokens
- `NODE_TOOL_CALL` and `NODE_TOOL_RESULT` node types for agent pipelines
- `content_id()` for stable content-addressed document identity
- `context_ref` in Provenance for multi-turn conversation chaining

**v0.1** (initial):
- Core format: HEADER, PROVENANCE, SEMANTIC, TRACE, PAYLOAD, ALTS, DELTA, CHECKSUM
- CBOR encoding with custom tags 1000–1002
- SHA-256 checksum integrity
