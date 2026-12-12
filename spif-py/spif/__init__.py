"""SPIF — Semantic Provenance Inference Format v0.2.

Cryptographically signed, tamper-evident provenance for AI outputs.
"""

from .types import (
    Distribution,
    NodeRef,
    Node,
    TraceStep,
    Provenance,
    SemanticLayer,
    Alternative,
    Delta,
    Signature,
    SPIFDocument,
    TaskInfo,
    RevocationStatement,
    TimestampAnchor,
)
from .writer import SPIFWriter, compute_content_id
from .keystore import SPIFKeyStore, verify_with_keystore
from .format import (
    NODE_TEXT, NODE_CODE, NODE_FACT, NODE_CONCEPT, NODE_MULTIMODAL,
    NODE_TOOL_CALL, NODE_TOOL_RESULT,
    DIST_SEM_FACTUAL, DIST_SEM_STABILITY, DIST_SEM_EPISTEMIC, DIST_SEM_TOKEN_PROB,
    KNOWN_DIST_SEMANTICS,
    TOOL_ERROR_PERMISSION, TOOL_ERROR_TIMEOUT, TOOL_ERROR_RATE_LIMIT,
    TOOL_ERROR_VALIDATION, TOOL_ERROR_CONNECTION,
)
from .reader import (
    SPIFReader,
    SPIFError, SPIFMagicError, SPIFVersionError,
    SPIFChecksumError, SPIFSignatureError, SPIFFormatError,
)
from .renderer import SPIFRenderer
from .replay import ReplayGuard, SPIFReplayError
from .exporters.lossless_json import to_lossless_json, from_lossless_json
from .exporters.msgpack import to_msgpack, from_msgpack
from .crypto import (
    derive_key_from_mnemonic,
    load_pem_private_key,
    generate_key,
    export_pem_private_key,
    export_pem_public_key,
)
from .trust import (
    VerificationReport,
    ReferenceResolution,
    verify_artifact,
    create_revocation,
    create_revocation_hybrid,
    attach_revocations,
    extract_revocations,
    save_revocation_list,
    load_revocation_statements,
    create_timestamp_anchor,
    attach_timestamp,
    extract_timestamp,
    artifact_digest,
)
from .eu_ai_act import DeployerOutput, build_deployer_output
from .governance import (
    EVENT_TYPES,
    EVENT_ROLE_BY_TYPE,
    GovernanceEvent,
    TrustDecision,
    build_event_document,
    event_from_document,
    sign_event,
    sign_event_hybrid,
    verify_event,
    verify_chain,
)
from .provenance import (
    PROFILE_NAME as PROVENANCE_PROFILE_NAME,
    AgentKey,
    Certificate,
    ProvenanceEvent,
    LinkReport,
    AnchorReport,
    ChainReport,
    build_event_document as build_provenance_event_document,
    event_from_document as provenance_event_from_document,
    sign_event as sign_provenance_event,
    issue_certificate,
    verify_certificate,
    issue_delegation,
    sign_receipt,
    anchor_checkpoint_seal,
    task_state_digest,
    verify_chain as verify_provenance_chain,
)

__all__ = [
    "Distribution", "NodeRef", "Node", "TraceStep",
    "Provenance", "SemanticLayer", "Alternative", "Delta", "Signature", "SPIFDocument",
    "TaskInfo", "RevocationStatement", "TimestampAnchor",
    "VerificationReport", "ReferenceResolution", "verify_artifact",
    "create_revocation", "create_revocation_hybrid",
    "attach_revocations", "extract_revocations",
    "save_revocation_list", "load_revocation_statements",
    "create_timestamp_anchor", "attach_timestamp", "extract_timestamp",
    "artifact_digest",
    "SPIFWriter", "SPIFReader", "SPIFRenderer", "compute_content_id",
    "SPIFKeyStore", "verify_with_keystore",
    "SPIFError", "SPIFMagicError", "SPIFVersionError",
    "SPIFChecksumError", "SPIFSignatureError", "SPIFFormatError",
    "ReplayGuard", "SPIFReplayError",
    "NODE_TEXT", "NODE_CODE", "NODE_FACT", "NODE_CONCEPT", "NODE_MULTIMODAL",
    "NODE_TOOL_CALL", "NODE_TOOL_RESULT",
    "DIST_SEM_FACTUAL", "DIST_SEM_STABILITY", "DIST_SEM_EPISTEMIC", "DIST_SEM_TOKEN_PROB",
    "KNOWN_DIST_SEMANTICS",
    "TOOL_ERROR_PERMISSION", "TOOL_ERROR_TIMEOUT", "TOOL_ERROR_RATE_LIMIT",
    "TOOL_ERROR_VALIDATION", "TOOL_ERROR_CONNECTION",
    "to_lossless_json", "from_lossless_json",
    "to_msgpack", "from_msgpack",
    "derive_key_from_mnemonic", "load_pem_private_key",
    "generate_key", "export_pem_private_key", "export_pem_public_key",
    "DeployerOutput", "build_deployer_output",
    "EVENT_TYPES", "EVENT_ROLE_BY_TYPE", "GovernanceEvent", "TrustDecision",
    "build_event_document", "event_from_document", "sign_event", "sign_event_hybrid", "verify_event", "verify_chain",
    "PROVENANCE_PROFILE_NAME", "AgentKey", "Certificate", "ProvenanceEvent",
    "LinkReport", "AnchorReport", "ChainReport", "build_provenance_event_document",
    "provenance_event_from_document", "sign_provenance_event",
    "issue_certificate", "verify_certificate", "issue_delegation",
    "sign_receipt", "anchor_checkpoint_seal", "task_state_digest",
    "verify_provenance_chain",
]
