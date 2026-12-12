# Agent Provenance Profile — Draft Amendment

**Status: DRAFT, for review. Not part of the specification.**
This document drafts a new application profile for agent run
provenance, proposed as **§7.11** of `docs/SPEC.md`, in the pattern of
the clinical-governance profile (§7.9.6). It is the spec-first step of
build step 2 of the agent-provenance design
(`spif-agent-provenance-design-2026-12-11.md`): event schema and
delegation certificate format, with conformance vector definitions.
No implementation is specified into existence by this draft alone;
executable vectors and reference code are a later step, after review.

Terminology is §7.9/§7.10 terminology throughout: *gate* (§7.9.2),
*pin* (`expected_signer` / `expected_signers`, §7.9.2), *bound* and
*unbound construction* (§7.10), the §7.7 trust taxonomy (`VALID`,
`REVOKED`, `INVALID`, `UNSIGNED`, `UNVERIFIABLE`, `UNBOUND`), and
`artifact_digest` (§7.7: SHA-256 of the §7.2 signing body).

---

## §7.11 Agent Provenance (v1.6, draft, proposed normative)

An agent **run** — one task executed by one or more agents, possibly
spanning models and organizations — is recorded as a sequence of
**segments**, not as a single attestation. A segment is the maximal
span of work produced by one model under one agent key. A model
switch, an agent switch, or a delegation closes the current segment
and opens another; the boundary itself is a recorded event (§7.11.2),
so fault for a bad span of work localizes to exactly one segment, and
no participant can rewrite a boundary after the fact.

The profile's carrier is the ordinary SPIF document, as in §7.9.6:
one run record is one SPIF document, signed by the recording agent.
**No wire-format change, no new chunks, no version bump.** Segment
records, delegation certificates, and receipts are documents and
document content under the existing rules; everything in this section
is assessment procedure layered on §§7.2–7.10.

### 7.11.1 Segment records

Each segment record carries, at minimum:

| Field | Meaning |
|---|---|
| `run_id` | Identifier of the run this segment belongs to. |
| `segment_id` | Identifier of this segment, unique within the run. |
| `parent` | The `segment_id` this segment continues from, or the delegation (§7.11.3) that opened it. Absent only for a run's first segment. |
| `agent` | The producing agent's signer id (§7.9.1 identity rule). |
| `model` | The model identity claim: provider, model name, and version, as strings. |
| `model_attestation` | Who vouches for the `model` claim — see below. |
| `input_digest` | SHA-256 over the canonical CBOR of the segment's input state. |
| `output_digest` | The `artifact_digest` (§7.7) of the segment's sealed output, when the output is a SPIF artifact; otherwise SHA-256 over the canonical CBOR of the output state. |
| `cost` | Optional, informational: the cost attributed to this segment, in the recording deployment's units. |

**Attestation levels.** Providers mostly do not sign inference
responses today, so the profile records *who vouches* for a model
claim and never lets a record claim more than its evidence carries:

- `self` — the producing agent asserts its own model identity.
  Weakest; no evidence beyond the segment signature itself.
- `orchestrator` — the orchestrator that dispatched the segment
  countersigns the pair (`segment_id`, `model`). The evidence is the
  orchestrator's signature, referenced by the digest of the
  countersigned statement. This is the expected normal case.
- `provider` — the model provider issued a signed receipt for the
  inference. The evidence is the receipt artifact, referenced by
  digest. Strongest, available only where a provider offers it.

A segment MUST NOT record a level above the evidence it references:
`orchestrator` requires the countersignature to exist and verify;
`provider` requires the receipt to exist and verify. A verifier
reports the level as recorded and MUST NOT upgrade it. The level is a
statement about evidence, not a score: a `self` segment is not
invalid, it is merely self-vouched.

### 7.11.2 Segment boundaries

A segment closes, and a successor opens, on any of:

- **Model switch** — the same agent continues on a different model.
  The boundary event records `from_model` and `to_model` (the §7.11.1
  model identity form). The successor segment's `parent` is the
  closed segment.
- **Agent switch without delegation** — a different agent key
  continues the same task in the same trust domain (e.g. a fallback
  worker). Recorded as a boundary event naming both signer ids.
- **Delegation** — §7.11.3. The delegation certificate *is* the
  boundary event; no separate record is needed.

Boundary events are part of the run record and are covered by the
recording agent's signature over the record, exactly as segment
records are. A boundary that is not recorded does not exist for
verification purposes: two spans of work with no recorded boundary
between them assess as one segment, attributed to the earlier span's
agent and model.

### 7.11.3 Delegation certificates and receipts

When agent **A** spawns subagent **B**, the spawn is a **signed
handoff** in two documents:

**The delegation certificate** is a SPIF document signed by A whose
body binds:

| Field | Meaning |
|---|---|
| `delegator` | A's signer id. |
| `delegate` | B's signer id. For a hybrid B, the identity is the §7.9.3 single identity covering both key components. |
| `delegate_model` | B's model identity (§7.11.1 form), with its attestation level. |
| `task_state_digest` | SHA-256 over the canonical CBOR of the *exact* task state handed to B. |
| `scope` | The capabilities B is authorized to use (tool names, resource classes), as an enumerated set. |
| `budget` | The limits A grants B: cost units, wall-clock, and token ceilings, as applicable. |
| `parent` | The `run_id` and `segment_id` from which A delegates. |
| `authority` | A's own authority reference: the segment or delegation under which A itself acts. For a cross-organization delegation, both organizations' chain identifiers (see Verification). |

**The receipt** is a SPIF document signed by B whose body carries
`cert_digest` (the `artifact_digest` of the certificate) and the
same `task_state_digest`. The receipt is B's countersignature over
the handoff: B attests it received exactly that state under exactly
that certificate. The receipt is a separate document, not an entry
appended to the certificate, so the certificate is immutable once
issued and the pair follows the statement pattern of §7.7.

Neither document is valid as a handoff alone. A delegation exists for
verification only as a matched pair: certificate and receipt whose
digests agree, the receipt signed by the key the certificate binds
as `delegate`.

**Signing construction.** A certificate or receipt signed by a
hybrid signer MUST use the bound construction
(`"ed25519+ml-dsa-65-bound"`, §7.10) when the signing implementation
supports it; new signers MUST NOT issue unbound hybrid delegations.
Classical (`"ed25519"`) certificates are ordinary classical entries
and assess under the §7.9.2 gate in force. Unbound hybrid
certificates are the legacy form and assess under §7.10.2, including
the binding cap (§7.11.4).

**Scope and budget are attestations, not enforcement.** Verification
establishes that A granted the recorded scope and budget and that B
accepted them; whether B *stayed within* them is assessed by
comparing B's segment records against the certificate, which a
verifier MAY report, and runtime enforcement remains the
orchestrator's responsibility. (Open question 3, below.)

### 7.11.4 Verification

A verifier assesses a run record segment by segment, in order, and
reports a **per-link status** for every segment and delegation, plus
one aggregate **chain status**. Per-link statuses reuse the §7.7
taxonomy. The aggregate follows §7.10.2's aggregation precedence,
unchanged:

> any INVALID link makes the chain INVALID; otherwise any
> UNVERIFIABLE link makes it UNVERIFIABLE; otherwise any UNBOUND
> link makes it UNBOUND; otherwise the chain is VALID.

**Delegation link checks.** A delegation link is VALID only when all
of the following hold:

1. The certificate's signature verifies under the gate in force,
   under its own construction's rules (§7.10 for hybrid entries).
2. A receipt exists whose `cert_digest` equals the certificate's
   `artifact_digest` and whose `task_state_digest` equals the
   certificate's.
3. The receipt's signature verifies, and its signer is the
   certificate's `delegate` — the key material the certificate binds,
   under the §7.9.1 identity rule.
4. The first segment attributed to B records the same
   `task_state_digest` as its input and the same model identity as
   the certificate's `delegate_model`.

Failure of check 2, 3, or 4 is INVALID: the handoff as recorded does
not match the handoff as accepted, or the work does not match the
handoff. Failure of check 1 follows the entry's own rules (INVALID on
cryptographic failure, UNVERIFIABLE when the entry cannot be
checked).

**The unbound middle link.** An unbound hybrid certificate or receipt
that verifies cryptographically but matches no consumer pin is
UNBOUND (§7.10.2), and the cap propagates by the aggregation rule
above: **a chain containing an unbound middle link reports UNBOUND
for the whole chain, and later bound links do not launder it back to
VALID.** Per-link reporting still shows each later link's own status,
so a consumer can see that the work after the legacy link is
well-formed and decide, as a matter of policy, whether to accept an
UNBOUND chain. A pin matching the unbound link's signer
(`expected_signer`, or membership in an exactly-matching
`expected_signers` set) lifts the cap for that link exactly as in
§7.10.2; `known_keys` provisioning is resolution, not pinning, and
does not lift it. There is no sunset: the unbound construction
remains acceptable indefinitely at the capped status under an
explicit classical gate, and capped under the PQ gates — the §7.10
settlement, restated for chains.

**Cross-organization chains.** A delegation whose `authority` names a
foreign organization's chain records that authority crossed a
boundary; the delegation is verified against the foreign chain's own
keys, resolved under the foreign chain's rules. The consumer's
**pinning set** — the set of foreign chain heads (or signer ids)
named by its pins — decides which foreign chains are acceptable:

- A foreign link whose chain is named by a matching pin assesses
  exactly as a domestic link.
- A foreign link with no matching pin is **UNVERIFIABLE**, not
  INVALID — the §7.9.2 invisible-not-invalid pattern: the link may be
  perfectly sound, but this consumer has not agreed to trust that
  chain, so it cannot check it to a verdict.

**Model claims.** A segment whose recorded model identity differs
from the model identity its opening delegation binds is INVALID
(check 4 above). Within a run with no delegation, a segment's model
claim stands at its recorded attestation level; verification reports
the level, it does not adjudicate the claim beyond its evidence.

**Time.** Segments and delegations MAY carry §7.8 TIMESTAMP
anchoring. Ordering of segments is established by the `parent` chain
and the digests, not by clocks: as in §7.7, a verifier MUST NOT gate
any verdict in this section on a clock reading.

---

## Conformance vector definitions (draft)

Definitions only, in the style of `vectors/manifest.json`; executable
artifacts and a profile runner are a later step. Ids continue the
kit's numbering (the kit currently ends at case 38). Each definition
names the setup, the profile-level expectation, and the §7.7 fields
the underlying documents must report. The profile-level fields are
`chain_status` and the per-link `links` list; a profile runner
asserts both, reusing the trust-report fields (`trust_status`,
`signature_status`) for each underlying document.

**Case 39 — `delegation_valid`.**
A bound hybrid certificate from A binding B's key, B's model, and a
task-state digest; B's receipt over the same digests; B's first
segment matching both. Same organization.
Expected: `chain_status` VALID; every link VALID; certificate and
receipt each report `trust_status` VALID, `signature_status` valid.

**Case 40 — `delegation_task_state_tampered`.**
Case 39's pair, with the task state B actually received altered
after the certificate was issued, so the receipt's (or the segment's)
`task_state_digest` no longer equals the certificate's.
Expected: `chain_status` INVALID; the delegation link INVALID
(check 2/4 failure); both documents' own signatures still verify —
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
Case 43's artifacts, verified with `expected_signer` pinning the
certificate's signer (and the receipt's signer pinned as the
delegate).
Expected: `chain_status` VALID; the pin lifts the cap per §7.10.2,
exactly as for document entries.

**Case 45 — `delegation_cross_org_unpinned`.**
A certificate issued under organization X's chain delegating to B
under organization Y's chain, the `authority` field recording the
crossing; the pair is otherwise well-formed and verifies against Y's
keys. The consumer's pinning set names neither chain.
Expected: `chain_status` UNVERIFIABLE; the foreign link
UNVERIFIABLE (not INVALID); the domestic links report their own
statuses.

---

## Open questions surfaced by this draft

1. **Agent key custody.** The profile assumes agent keys exist and
   are provisioned (the §7.9.3 keystore pattern), but where production
   agent keys live — a cloud KMS, per-host keystores, orchestrator-
   held keys — is undecided. It gates any deployment past test keys
   and is the design doc's standing open decision (b).
2. **Provider receipt formats.** The `provider` attestation level
   references provider receipts by digest, deliberately format-free.
   If providers converge on a receipt format, the profile should
   register one rather than admit all. No provider format is
   registered by this draft.
3. **Scope/budget: attested vs enforced.** §7.11.3 makes scope and
   budget attestations that verification can compare against segment
   records, with enforcement left to orchestrators. Whether a
   verifier MUST report an out-of-scope segment as a link failure
   (INVALID) rather than an informational note needs a decision
   before the executable vectors are written — case definitions above
   currently take no position.
4. **Anchoring granularity.** Whether §7.8 anchoring should be
   expected per segment, per run record, or left to deployments is
   unstated; this draft only forbids clock-gated verdicts.
5. **Receipt form.** The draft chooses a separate receipt document
   over a second signature entry on the certificate (the §7.7
   statement pattern over the MULTISIG pattern). This is the format
   choice with the widest blast radius and the one most worth
   challenging in review.
