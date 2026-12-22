from typing import ClassVar, final

__all__ = [
    "CompiledBundle",
    "DenialCode",
    "ExecutionPermitSpec",
    "KernelEffect",
    "canonicalize_jcs",
    "compute_http_request_sha256",
    "compute_mcp_request_sha256",
    "generate_keypair",
    "sign_jws_jcs",
    "verify_ledger_chain",
    "verify_manifest_only",
    "verify_segment_meta",
]

@final
class DenialCode:
    NON_CANONICAL_PAYLOAD: ClassVar[DenialCode]
    MANIFEST_SIGNATURE_INVALID: ClassVar[DenialCode]
    POLICY_SIGNATURE_INVALID: ClassVar[DenialCode]
    MANIFEST_POP_FAILED: ClassVar[DenialCode]
    MANIFEST_EXPIRED: ClassVar[DenialCode]
    BUNDLE_ROLLBACK_DETECTED: ClassVar[DenialCode]
    TOKEN_ROLLBACK_DETECTED: ClassVar[DenialCode]
    MANIFEST_CEILING_EXCEEDED: ClassVar[DenialCode]
    SESSION_LOCKED: ClassVar[DenialCode]
    CHINESE_WALL_CONFLICT: ClassVar[DenialCode]
    POST_RESPONSE_ZONE_VIOLATION: ClassVar[DenialCode]
    LETHAL_TRIFECTA_BLOCK: ClassVar[DenialCode]
    CONFUSED_DEPUTY_BLOCK: ClassVar[DenialCode]
    SUBAGENT_UNCHARTERED: ClassVar[DenialCode]
    MAX_DEPTH_EXCEEDED: ClassVar[DenialCode]
    UPWARD_TAINT_REJECTED: ClassVar[DenialCode]
    UNSAFE_QUARANTINE_SCHEMA: ClassVar[DenialCode]
    UNTAGGED_MULTITENANT_RESPONSE: ClassVar[DenialCode]
    TOOL_UNCLASSIFIED: ClassVar[DenialCode]
    EXECUTION_PERMIT_MISSING: ClassVar[DenialCode]
    SESSION_STORE_UNAVAILABLE: ClassVar[DenialCode]
    LEDGER_WRITE_FAILED: ClassVar[DenialCode]
    RESPONSE_SIZE_EXCEEDED: ClassVar[DenialCode]
    SHADOW_WINDOW_EXPIRED: ClassVar[DenialCode]
    APPROVAL_REPLAYED: ClassVar[DenialCode]
    APPROVAL_ARGS_MISMATCH: ClassVar[DenialCode]
    APPROVAL_SIGNER_UNTRUSTED: ClassVar[DenialCode]
    APPROVAL_CANNOT_OVERRIDE_INVARIANT: ClassVar[DenialCode]
    MCP_HEADER_BODY_MISMATCH: ClassVar[DenialCode]
    CEDAR_DEFAULT_DENY: ClassVar[DenialCode]

    @property
    def value(self) -> str: ...
    def __str__(self) -> str: ...
    def __int__(self) -> int: ...
    def __hash__(self) -> int: ...
    def __eq__(self, value: object, /) -> bool: ...
    @staticmethod
    def from_str(code: str) -> DenialCode: ...

@final
class ExecutionPermitSpec:
    @property
    def permit_id(self) -> str: ...
    @property
    def session_id(self) -> str: ...
    @property
    def scope_id(self) -> str: ...
    @property
    def tool_id(self) -> str: ...
    @property
    def bound_request_sha256(self) -> str: ...
    @property
    def allow_private_egress(self) -> bool: ...
    @property
    def max_response_bytes(self) -> int: ...
    @property
    def expires_at_utc(self) -> int: ...
    def __hash__(self) -> int: ...
    def __eq__(self, value: object, /) -> bool: ...

@final
class KernelEffect:
    @property
    def decision(self) -> str: ...
    @property
    def denial_code(self) -> DenialCode | None: ...
    @property
    def matched_cedar_rule_ids(self) -> list[str]: ...
    @property
    def intent_draft_json(self) -> str | None: ...
    @property
    def permit_spec(self) -> ExecutionPermitSpec | None: ...
    @property
    def lineage_claims_out_json(self) -> str | None: ...
    @property
    def state_mutations_json(self) -> str: ...
    @property
    def consumed_pop_jti(self) -> tuple[str, int] | None: ...
    @property
    def consumed_approval_jti(self) -> tuple[str, int] | None: ...
    def __hash__(self) -> int: ...
    def __eq__(self, value: object, /) -> bool: ...

@final
class CompiledBundle:
    @staticmethod
    def from_bundles(
        trust_bundle_json: str,
        manifest_jws: str,
        policy_jws: str,
        now_utc: int,
    ) -> CompiledBundle: ...
    def evaluate(
        self,
        now_utc: int,
        session_snapshot_json: str,
        event_json: str,
        raw_proofs_json: str,
    ) -> KernelEffect: ...
    @property
    def bundle_epoch(self) -> int: ...
    @property
    def revocation_epoch(self) -> int: ...
    @property
    def manifest_digest(self) -> str: ...
    @property
    def policy_digest(self) -> str: ...
    def charter_effective_limits_json(self, agent_id: str) -> str: ...

def generate_keypair(alg: str = "EdDSA") -> tuple[str, str]: ...
def sign_jws_jcs(
    typ: str,
    kid: str,
    alg: str,
    private_pkcs8_pem: str,
    payload_json: str,
) -> str: ...
def canonicalize_jcs(payload_json: str) -> bytes: ...
def compute_http_request_sha256(
    method: str,
    origin: str,
    path_query: str,
    body_bytes: bytes,
) -> str: ...
def compute_mcp_request_sha256(
    method: str,
    target: str,
    params_json: str,
) -> str: ...
def verify_manifest_only(
    trust_bundle_json: str,
    manifest_jws: str,
    now_utc: int,
) -> str: ...
def verify_ledger_chain(
    trust_bundle_json: str,
    ledger_entries_jws: list[str],
    witness_entries_jws: list[list[str]],
    allow_archived_prefix: bool = False,
) -> str: ...
def verify_segment_meta(
    trust_bundle_json: str,
    segment_meta_jws: str,
) -> str: ...
