# Agent Provenance Profile — Draft Amendment

**Status: DRAFT, for review. Not part of the specification.**
This document drafts a new application profile for agent run
provenance, proposed as **§7.11** of `docs/SPEC.md`, in the pattern of
the clinical-governance profile (§7.9.6). It formalizes the event
schema and delegation certificate format of the agent-provenance
design (`spif-agent-provenance-design-2026-12-11.md`, §"Event schema",
§"Identity and delegation", §"Multi-model and subagent provenance")
as build step 2 of that design's build order: spec amendment first,
conformance vectors defined here, executable vectors and reference
code after review.

Terminology is §7.9/§7.10 terminology throughout: *gate* (§7.9.2),
*pin* (`expected_signer` / `expected_signers`, §7.9.2), *bound* and
*unbound construction* (§7.10), the §7.7 trust taxonomy (`VALID`,
`REVOKED`, `INVALID`, `UNSIGNED`, `UNVERIFIABLE`, `UNBOUND`), and
`artifact_digest` (§7.7: SHA-256 of the §7.2 signing body).

---

## §7.11 Agent Provenance (v1.6, draft, proposed normative)

A provenance **run record** is a hash-chained sequence of signed
**events**: each event is signed by the acting agent's key and carries
the digest of its predecessor, so the trail is tamper-evident as a
whole, not event by event. The record is evidence, not a log: it must
be able to settle, offline and years later, what happened, who did it
under whose authority, which model produced each part, who approved
what, and when — with "when" resting on external anchoring (§7.8),
never on the signer's clock alone.

The carriage follows the §7.9.6 profile pattern: an event is carried
as an ordinary SPIF document whose body is the event record, and the
chain is formed by each event's `prev` field naming the
`artifact_digest` of the preceding event document. **No wire-format
change, no new chunks, no version bump.** Everything in this section
is assessment procedure layered on §§7.2–7.10. (Open question 5:
whether a multi-event single-document carriage should also be
registered.)

### 7.11.1 Event schema

Every event record carries:

| Field | Meaning |
|---|---|
| `run_id` | Identifier of the run. Constant across the run's chain. |
| `event_type` | One of the core types below. |
| `prev` | `artifact_digest` of the preceding event in the chain. Absent only in `run_start`. |
| `agent` | The acting agent's signer id, under the §7.11.2 cert hierarchy. |
| `cert_chain` | The signer's cert chain (§7.11.2), by reference or in full. |
| `payload_refs` | Optional: content-addressed references to payloads held *outside* the artifact (§7.11.5). The artifact carries hashes, never bulk payloads. |

Core event types:

- **`run_start`** — `run_id`, the principal (user/org) on whose
  behalf the run acts, the opening agent's identity cert, and the
  run's granted scope.
- **`model_segment_start` / `model_segment_end`** — §7.11.3.
- **`delegation`** — §7.11.4. The spawn of a subagent is a signed
  handoff event in the parent's chain; the child's receipt is its
  own signed event (§7.11.4).
- **`tool_call` / `tool_result`** — tool name, input digest, output
  digest, and `payload_refs` for the underlying payloads.
- **`approval`** — who or what (a human, or a policy gate) approved a
  gated action, and the digest of the action approved. SPIF seals
  approval decisions; it does not make them (the design's non-goal:
  no prevention).
- **`checkpoint_seal`** — a periodic seal over the current chain
  head. Sealing is incremental, as the run happens: a crashed or
  killed run leaves a verifiable partial trail ending at its last
  checkpoint, not no trail at all.
- **`run_end`** — terminal status. The *absence* of `run_end` after
  the last checkpoint is itself evidence the run did not finish
  cleanly, and a verifier reports it as such.

### 7.11.2 Identity: the cert hierarchy

Authority in a run flows down a three-tier key hierarchy:

- an **org/user key** certifies **agent keys**;
- an **agent key** certifies **subagent keys** (via §7.11.4
  delegation).

A certificate binds a key to its scope statement: the tools allowed,
a spend ceiling, and an expiry. Certificates are short-lived. Every
signature in a run record names its cert chain, so verification
reconstructs the full chain of authority — principal → orchestrator
→ subagent → tool call — and assesses each link against its
certificate's scope.

A hybrid signer's certificate covers the §7.9.3 single identity
(both key components under one signer id); there is no
component-level identity, here as in §7.9.3. Key-level revocation
(§7.9.3) names the signer id and revokes the identity at every tier
it appears.

**Pinning sets.** A verifier's acceptance rule is a pinning set in
the sense of §7.9.2: the set of principals and agents — domestic or
foreign (§7.11.6) — whose chains it accepts. `expected_signer` and
`expected_signers` are the mechanism; §7.11.6 gives their effect on
provenance chains, including the §7.10 binding cap.

### 7.11.3 Model segments and attestation levels

**Runs are model segments, not model runs.** A run is a sequence of
segments, each produced by one model under one agent key.
`model_segment_start` records:

| Field | Meaning |
|---|---|
| `segment_id` | Identifier of this segment, unique within the run. |
| `provider`, `model_id`, `model_version` | The model identity claim, as reported by the provider's API. |
| `agent` | The agent key producing the segment. |
| `authorized_by` | The delegation (§7.11.4) or `run_start` that authorized this segment. |
| `attestation` | Who vouches for the model claim — below. |

A mid-run model switch — fallback, escalation, routing — closes the
current segment (`model_segment_end`) and opens another; the switch
and its reason are themselves events in the chain. A span of work
with no recorded segment boundary assesses as part of the earlier
segment, attributed to the earlier segment's agent and model.

**Attestation levels.** Most model providers do not sign their
responses today, so a model claim is only as strong as who attests
it. Every segment carries exactly one level:

- `self` — the agent process asserts which model it called. Weakest.
- `orchestrator` — the delegating parent (or the dispatching
  orchestrator) attests which model the segment was dispatched to.
  The normal case today.
- `provider` — the provider signed the inference receipt. Strongest;
  rare today, supported when available.

The evidence for `orchestrator` is the attestor's signature over the
segment's opening; for `provider`, the provider's receipt, referenced
by digest in `payload_refs`. A record MUST NOT claim a level above
the evidence it carries, and a verifier reports the level as
recorded and MUST NOT upgrade it. Auditors see the level; the record
never overclaims. A `self` segment is not invalid — it is merely
self-vouched.

**Cost attribution.** Cost is attributed per segment, not per run:
each segment's closing records its cost in the deployment's units,
so spend by model is auditable and a subagent's budget overrun is
attributable to the delegation that authorized it (§7.11.4).

### 7.11.4 Delegation certificates and receipts

When agent **A** (model X) spawns subagent **B** (model Y), the spawn
is a **signed handoff**:

**The delegation certificate** is A's signed `delegation` event,
binding:

| Field | Meaning |
|---|---|
| `delegate` | B's key certificate: B's signer id under §7.11.2 (for a hybrid B, the §7.9.3 identity covering both components), certified by A's key for this run. |
| `delegate_model` | B's model identity (§7.11.3 form) with its attestation level. |
| `task_state_digest` | SHA-256 over the canonical CBOR of the *exact* task state handed to B. |
| `scope` | The capabilities B is authorized to use (tools allowed, resource classes), as an enumerated set — the certificate's scope statement under §7.11.2. |
| `budget` | The limits A grants B: spend ceiling, wall-clock, token ceilings, as applicable. |
| `authority` | A's own position in the cert chain: the segment or delegation under which A itself acts. For a cross-organization delegation, both organizations' chain identifiers (§7.11.6). |

**The receipt** is B's own signed event whose body carries the
delegation event's `artifact_digest` and the same
`task_state_digest`. It is B's countersignature over the handoff: B
attests it received exactly that state under exactly that
certificate. If B's output is bad, the trail localizes the fault to
B's segment; if B was handed corrupted state, A's delegation event
shows it. Neither side can rewrite the boundary afterward.

A delegation exists for verification only as a matched pair:
certificate and receipt whose digests agree, the receipt signed by
the key the certificate certifies as `delegate`.

**Signing construction.** A certificate or receipt signed by a
hybrid signer MUST use the bound construction
(`"ed25519+ml-dsa-65-bound"`, §7.10); new signers MUST NOT issue
unbound hybrid delegations.
Classical (`"ed25519"`) certificates are ordinary classical entries
and assess under the §7.9.2 gate in force. Unbound hybrid
certificates are the legacy form and assess under §7.10.2, including
the binding cap (§7.11.6).

**Scope and budget are attestations, not enforcement.** Verification
establishes that A granted the recorded scope and budget and that B
accepted them; a verifier MAY report B's segments exceeding them
(the per-segment cost attribution of §7.11.3 exists for exactly
this), and runtime enforcement remains the orchestrator's
responsibility. (Open question 3.)

### 7.11.5 Payload custody

Payloads — prompts, tool inputs and outputs, transcripts — are a
liability as well as evidence. They are stored **outside** the
artifact, content-addressed by the digests inside it, under the
operator's own access control; SPIF defines the addressing and
disclosure contract, not a storage service. An auditor receives the
artifact plus only the payload slices relevant to a dispute; each
slice verifies against its digest. Redaction is therefore a
disclosure decision, never an edit: the artifact itself is never
modified after sealing.

### 7.11.6 Verification

A verifier assesses a run record event by event, in chain order, and
reports a **per-link status** for every segment and delegation, plus
one aggregate **chain status**. Per-link statuses reuse the §7.7
taxonomy. The aggregate follows §7.10.2's aggregation precedence,
unchanged:

> any INVALID link makes the chain INVALID; otherwise any
> UNVERIFIABLE link makes it UNVERIFIABLE; otherwise any UNBOUND
> link makes it UNBOUND; otherwise the chain is VALID.

**Chain continuity.** Each event's `prev` must equal the preceding
event's `artifact_digest`, and each `checkpoint_seal` must cover the
chain head at its position. A gap, a reordering, or a checkpoint that
does not match its head is INVALID. A chain that ends without
`run_end` verifies up to its last checkpoint and is reported as an
incomplete run — a finding about the run, not a verification failure
of the events that exist.

**Delegation link checks.** A delegation link is VALID only when all
of the following hold:

1. The certificate's signature verifies under the gate in force,
   under its own construction's rules (§7.10 for hybrid entries),
   and the certificate's cert chain (§7.11.2) verifies up to the
   delegator's principal.
2. A receipt exists whose delegation digest equals the
   certificate's `artifact_digest` and whose `task_state_digest`
   equals the certificate's.
3. The receipt's signature verifies, and its signer is the
   certificate's `delegate` — the key material the certificate
   binds, under the §7.9.1 identity rule.
4. The first segment attributed to B records the same
   `task_state_digest` as its input and the same model identity as
   the certificate's `delegate_model`.

Failure of check 2, 3, or 4 is INVALID: the handoff as recorded does
not match the handoff as accepted, or the work does not match the
handoff. Failure of check 1 follows the entry's own rules (INVALID
on cryptographic failure, UNVERIFIABLE when the entry cannot be
checked).

**The unbound middle link.** An unbound hybrid certificate or
receipt that verifies cryptographically but matches no consumer pin
is UNBOUND (§7.10.2), and the cap propagates by the aggregation rule
above: **a chain containing an unbound middle link reports UNBOUND
for the whole chain, and later bound links do not launder it back to
VALID.** Per-link reporting still shows each later link's own
status, so a consumer can see that the work after the legacy link is
well-formed and decide, as a matter of policy, whether to accept an
UNBOUND chain. A pin matching the unbound link's signer
(`expected_signer`, or membership in an exactly-matching
`expected_signers` set) lifts the cap for that link exactly as in
§7.10.2; `known_keys` provisioning is resolution, not pinning, and
does not lift it. There is no sunset: the unbound construction
remains acceptable indefinitely at the capped status under an
explicit classical gate, and capped under the PQ gates — the §7.10
settlement, restated for chains.

**Cross-organization chains.** A subagent may belong to another
organization (A2A-style handoffs). Its events verify against its own
organization's cert chain; the local parent's `delegation` event
records that authority was handed across the boundary, and to whom.
The consumer's **pinning set** decides which foreign chains are
acceptable:

- A foreign link whose chain is named by a matching pin assesses
  exactly as a domestic link.
- A foreign link with no matching pin is **UNVERIFIABLE**, not
  INVALID — the §7.9.2 invisible-not-invalid pattern: the link may
  be perfectly sound, but this consumer has not agreed to trust that
  chain, so it cannot check it to a verdict.

**Model claims.** A segment whose recorded model identity differs
from the model identity its authorizing delegation binds is INVALID
(check 4 above). A segment's model claim otherwise stands at its
recorded attestation level; verification reports the level, it does
not adjudicate the claim beyond its evidence.

**Time.** `checkpoint_seal` events SHOULD carry §7.8 TIMESTAMP
anchoring — an ed25519 TSA countersignature per §7.8, or a
transparency-log receipt, stored with the artifact (an RFC 3161
token, where used, is obtained out-of-band: RFC 3161 as a network
protocol is out of scope in v1.3) — so "when" rests on a third
party. Ordering of
events is established by the chain and the digests, not by clocks:
as in §7.7, a verifier MUST NOT gate any verdict in this section on
a clock reading.

**Anchor reporting.** For each `checkpoint_seal`, the verifier
reports the seal's anchor state alongside the link reports, with
the TSA identity and asserted time recorded as reported in the
chunk: `anchored` (a §7.8 TIMESTAMP chunk is present and its
countersignature verifies over the seal's `artifact_digest`, and —
when the consumer supplies TSA pins — the anchor's authority is
among them), `unanchored` (no TIMESTAMP chunk), `anchor_invalid`
(a chunk is present but malformed, or its countersignature does
not verify over the seal's digest), or `unverified` (the
countersignature verifies but the consumer's TSA pins name other
authorities, or the authority is not a self-describing key and the
countersignature cannot be checked). Anchor state is evidence, on
the same footing as §7.11.4's scope findings: it never changes a
link status or the chain status — §7.8's rule that a failed or
absent anchor is not a trust failure of the artifact, and this
section's rule that no verdict gates on a clock, both apply.

---

## Conformance vector definitions (draft)

Definitions only, in the style of `vectors/manifest.json`;
executable artifacts and a profile runner are a later step. Ids
continue the kit's numbering (the kit currently ends at case 38).
Each definition names the setup, the profile-level expectation, and
the §7.7 fields the underlying documents must report. The
profile-level fields are `chain_status` and the per-link `links`
list; a profile runner asserts both, reusing the trust-report fields
(`trust_status`, `signature_status`) for each underlying document.

**Case 39 — `delegation_valid`.**
A bound hybrid certificate from A binding B's key, B's model, and a
task-state digest; B's receipt over the same digests; B's first
segment matching both. Same organization.
Expected: `chain_status` VALID; every link VALID; certificate and
receipt each report `trust_status` VALID, `signature_status` valid.

**Case 40 — `delegation_task_state_tampered`.**
Case 39's pair, with the task state B actually received altered
after the certificate was issued. Two variants, each defined and
executed independently:

- **40a — receipt-digest mismatch.** The receipt's
  `task_state_digest` no longer equals the certificate's.
  Expected: `chain_status` INVALID; the delegation link INVALID
  (check 2 failure); both documents' own signatures still verify —
  the failure is the mismatch, not the cryptography.
- **40b — segment-digest mismatch.** The receipt matches the
  certificate, but B's first segment records a different
  `task_state_digest` as its input.
  Expected: `chain_status` INVALID; the delegation link INVALID
  (check 4 failure); both documents' own signatures still verify —
  the failure is the mismatch, not the cryptography.

**Case 41 — `delegation_model_swap`.**
Case 39's pair, with B's first segment recording a different model
identity than the certificate's `delegate_model`.
Expected: `chain_status` INVALID; the delegation link INVALID
(check 4 failure).

**Case 42 — `delegation_splice`.**
A's genuine certificate binding B, paired with a receipt over the
correct digests but signed by an attacker's key C.
Expected: `chain_status` INVALID; the delegation link INVALID
(check 3 failure: receipt signer is not the bound delegate). This is
the delegation form of the §7.10 splice family: the certificate is
genuine, the countersignature is not B's.

**Case 43 — `delegation_unbound_legacy`.**
Case 39's handoff issued with the unbound hybrid construction
(`"ed25519+ml-dsa-65"`), no consumer pin supplied. Both components of
both documents verify.
Expected: `chain_status` UNBOUND; the delegation link UNBOUND; both
documents report `trust_status` UNBOUND with `signature_status`
valid — the §7.10.2 cap, applied to a chain.

**Case 44 — `delegation_unbound_pinned`.**
Case 43's artifacts, verified with pins matching both signers (the
certificate's signer and the receipt's delegate).
Expected: `chain_status` VALID; the pins lift the cap per §7.10.2,
exactly as for document entries.

**Case 45 — `delegation_cross_org_unpinned`.**
A certificate issued under organization X's chain delegating to B
under organization Y's chain, the `authority` field recording the
crossing; the pair is otherwise well-formed and verifies against Y's
keys. The consumer's pinning set names neither chain.
Expected: `chain_status` UNVERIFIABLE; the foreign link
UNVERIFIABLE (not INVALID); the domestic links report their own
statuses.

**Case 46 — `delegation_unbound_middle_link`.**
Case 39's bound handoff opens the chain; mid-chain, B delegates to
subagent C with the unbound hybrid construction
(`"ed25519+ml-dsa-65"`), C's receipt over the same digests; after
it, a bound hybrid segment from C matching that delegation. No
consumer pin supplied. All components of all documents verify.
Expected: `chain_status` UNBOUND; the middle delegation link
UNBOUND, its certificate and receipt reporting `trust_status`
UNBOUND with `signature_status` valid; the later bound link VALID
per-link, its documents reporting `trust_status` VALID,
`signature_status` valid — the §7.11.6 middle-link rule: the cap
propagates, and the later bound link does not launder the chain
back to VALID.

---

## Open questions surfaced by this draft

1. **Agent key custody.** The profile assumes the §7.11.2 cert
   hierarchy can be provisioned, but where production agent keys
   live — a cloud KMS, per-host keystores, orchestrator-held keys —
   is undecided. It gates any deployment past test keys and is the
   design doc's standing open decision.
2. **Provider receipt formats.** The `provider` attestation level
   references provider receipts by digest, deliberately format-free.
   If providers converge on a receipt format, the profile should
   register one rather than admit all. No provider format is
   registered by this draft.
3. **Scope/budget: attested vs enforced.** §7.11.4 makes scope and
   budget attestations that verification can compare against segment
   records, with enforcement left to orchestrators. Whether a
   verifier MUST report an out-of-scope segment as a link failure
   (INVALID) rather than an informational note needs a decision
   before the executable vectors are written — the case definitions
   above currently take no position.
4. **Anchoring service and granularity.** The design leaves RFC 3161
   TSA vs transparency log vs both open, and this draft does not
   fix the granularity (per checkpoint is assumed; per segment and
   per run are the alternatives). Both choices are deployment-facing
   and should be settled before the anchoring tooling step.
5. **Event carriage.** §7.11 registers the §7.9.6 carriage — one
   event per document, chained by digest. A multi-event
   single-document carriage would cut artifact counts for chatty
   runs; whether to register it as an alternative, with what chain
   semantics inside the document, is open.
