from __future__ import annotations

import copy
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import kest_kernel
from kest_runtime.errors import parse_kernel_value_error

from kest_devtools.keygen import (
    APPROVAL_DEV_KID,
    CANONICAL_CEDAR_SCHEMA_SHA256,
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    MANIFEST_DEV_KID,
    POLICY_DEV_KID,
    WORKLOAD_DEV_KID,
    DevtoolsUsageError,
)
from kest_devtools.verify import (
    decode_jws_claims_unverified,
    read_text_file,
    validate_trust_bundle_file,
)


@dataclass(frozen=True)
class CedarRuleSpec:
    rule_id: str
    occurrence: int
    effect: str
    header_norm: str
    cond_kind: str
    cond_norm: str
    full_norm: str
    has_duplicate_id: bool


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _skip_string(src: str, idx: int) -> int:
    """Advance past a Cedar double-quoted string literal starting at `idx`."""
    idx += 1
    n = len(src)
    while idx < n:
        ch = src[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == '"':
            return idx + 1
        idx += 1
    return n


def _strip_cedar_comments(src: str) -> str:
    """Remove `// ...` comments strictly OUTSIDE double-quoted Cedar string literals."""
    out: list[str] = []
    idx = 0
    n = len(src)
    while idx < n:
        ch = src[idx]
        if ch == '"':
            end = _skip_string(src, idx)
            out.append(src[idx:end])
            idx = end
        elif ch == "/" and idx + 1 < n and src[idx + 1] == "/":
            while idx < n and src[idx] != "\n":
                idx += 1
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _skip_ws(src: str, idx: int) -> int:
    n = len(src)
    while idx < n and src[idx].isspace():
        idx += 1
    return idx


def _read_balanced(src: str, idx: int, open_ch: str, close_ch: str) -> tuple[str, int] | None:
    if idx >= len(src) or src[idx] != open_ch:
        return None
    depth = 0
    start = idx + 1
    n = len(src)
    while idx < n:
        ch = src[idx]
        if ch == '"':
            idx = _skip_string(src, idx)
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return src[start:idx], idx + 1
        idx += 1
    return None


def parse_cedar_rules(policy_text: str) -> list[CedarRuleSpec]:
    """Parse Cedar statements cleanly preserving string literals, annotations, `when`, and `unless`."""
    cleaned = _strip_cedar_comments(policy_text)
    n = len(cleaned)
    idx = 0
    raw_items: list[tuple[str | None, str, str, str, str, str]] = []

    while idx < n:
        idx = _skip_ws(cleaned, idx)
        if idx >= n:
            break

        explicit_id: str | None = None
        while idx < n and cleaned[idx] == "@":
            ann_end = idx + 1
            while ann_end < n and (cleaned[ann_end].isalnum() or cleaned[ann_end] == "_"):
                ann_end += 1
            ann_name = cleaned[idx + 1 : ann_end]
            ann_pos = _skip_ws(cleaned, ann_end)
            if ann_pos < n and cleaned[ann_pos] == "(":
                bal = _read_balanced(cleaned, ann_pos, "(", ")")
                if bal is None:
                    break
                ann_body, idx = bal
                if ann_name == "id":
                    m_str = re.match(r'\s*"((?:\\.|[^"\\])*)"\s*$', ann_body)
                    if m_str:
                        raw_id = m_str.group(1)
                        explicit_id = re.sub(
                            r"\\(.)",
                            lambda m: {
                                "n": "\n",
                                "r": "\r",
                                "t": "\t",
                                '"': '"',
                                "\\": "\\",
                            }.get(m.group(1), m.group(1)),
                            raw_id,
                        )
            else:
                idx = ann_end
            idx = _skip_ws(cleaned, idx)

        if idx >= n:
            break

        effect = ""
        for kw in ("permit", "forbid"):
            if cleaned.startswith(kw, idx) and (
                idx + len(kw) >= n
                or not (cleaned[idx + len(kw)].isalnum() or cleaned[idx + len(kw)] == "_")
            ):
                effect = kw
                idx += len(kw)
                break
        if not effect:
            idx += 1
            continue

        idx = _skip_ws(cleaned, idx)
        hdr_bal = _read_balanced(cleaned, idx, "(", ")")
        if hdr_bal is None:
            idx += 1
            continue
        header_raw, idx = hdr_bal

        cond_kind = ""
        cond_raw = ""
        when_raw = ""
        full_cond_parts: list[str] = []
        idx = _skip_ws(cleaned, idx)
        while idx < n and cleaned[idx] != ";":
            matched_kw = ""
            for ckw in ("when", "unless"):
                if cleaned.startswith(ckw, idx) and (
                    idx + len(ckw) >= n
                    or not (cleaned[idx + len(ckw)].isalnum() or cleaned[idx + len(ckw)] == "_")
                ):
                    matched_kw = ckw
                    idx += len(ckw)
                    break
            if matched_kw:
                idx = _skip_ws(cleaned, idx)
                c_bal = _read_balanced(cleaned, idx, "{", "}")
                if c_bal is not None:
                    c_body, idx = c_bal
                    full_cond_parts.append(f"{matched_kw} {{{_norm_ws(c_body)}}}")
                    if matched_kw == "when":
                        cond_kind = "when"
                        when_raw = c_body if not when_raw else f"({when_raw}) && ({c_body})"
                    elif not cond_kind:
                        cond_kind = "unless"
                        cond_raw = c_body
                else:
                    idx += 1
            elif cleaned[idx] == '"':
                idx = _skip_string(cleaned, idx)
            else:
                idx += 1
            idx = _skip_ws(cleaned, idx)
        if idx < n and cleaned[idx] == ";":
            idx += 1
        if cond_kind == "when":
            cond_raw = when_raw
        raw_items.append(
            (explicit_id, effect, header_raw, cond_kind, cond_raw, " ".join(full_cond_parts))
        )

    id_counts: dict[str, int] = {}
    for exp_id, _, _, _, _, _ in raw_items:
        if exp_id is not None:
            id_counts[exp_id] = id_counts.get(exp_id, 0) + 1

    occ_seen: dict[str, int] = {}
    rules: list[CedarRuleSpec] = []
    for stmt_idx, (exp_id, effect, header_raw, cond_kind, cond_raw, full_cond) in enumerate(
        raw_items, start=1
    ):
        base_id = exp_id if exp_id is not None else f"{effect}#{stmt_idx}"
        occ = occ_seen.get(base_id, 0)
        occ_seen[base_id] = occ + 1
        has_dup = exp_id is not None and id_counts.get(exp_id, 0) > 1
        header_norm = _norm_ws(header_raw)
        cond_norm = _norm_ws(cond_raw)
        full_norm = f"{effect}({header_norm}) {full_cond}".strip()
        rules.append(
            CedarRuleSpec(
                rule_id=base_id,
                occurrence=occ,
                effect=effect,
                header_norm=header_norm,
                cond_kind=cond_kind,
                cond_norm=cond_norm,
                full_norm=full_norm,
                has_duplicate_id=has_dup,
            )
        )
    return rules


def _is_cedar_source(text: str) -> bool:
    stripped = _strip_cedar_comments(text).lstrip()
    return bool(re.match(r"^(?:@|(?:permit|forbid)(?=\s|\(|$))", stripped))


def compile_manifest_policy_pair(
    *,
    manifest_path: Path,
    policy_path: Path,
    trust_bundle_json: str | None = None,
    now_utc: int | None = None,
    allow_unsigned: bool = True,
) -> tuple[kest_kernel.CompiledBundle, dict[str, Any], str]:
    """Load & compile either signed (.jws) or unsigned (.json/.cedar via ephemeral keys) bundles."""
    now = int(time.time()) if now_utc is None else int(now_utc)
    raw_manifest = read_text_file(manifest_path, "manifest").strip()
    raw_policy = read_text_file(policy_path, "policy").strip()

    is_manifest_jws = manifest_path.suffix == ".jws" or (
        raw_manifest.count(".") == 2 and not raw_manifest.lstrip().startswith("{")
    )
    is_policy_jws = policy_path.suffix == ".jws" or (
        raw_policy.count(".") == 2 and not _is_cedar_source(raw_policy)
    )

    if is_manifest_jws or is_policy_jws:
        if not (is_manifest_jws and is_policy_jws):
            raise DevtoolsUsageError(
                "Both manifest and policy must share the same format (.jws pair or unsigned .json/.cedar pair)"
            )
        if trust_bundle_json is None:
            raise DevtoolsUsageError(
                "--trust-bundle is required when verifying signed .jws bundles"
            )
        try:
            compiled = kest_kernel.CompiledBundle.from_bundles(
                trust_bundle_json, raw_manifest, raw_policy, now
            )
        except ValueError as exc:
            code, msg = parse_kernel_value_error(exc)
            raise DevtoolsUsageError(f"Bundle compilation failed ({code.value}): {msg}") from exc
        manifest_claims = decode_jws_claims_unverified(raw_manifest)
        policy_claims = decode_jws_claims_unverified(raw_policy)
        if manifest_claims is None or policy_claims is None:
            raise DevtoolsUsageError("Failed decoding signed JWS claims")
        cedar_text = str(policy_claims.get("cedar_policies", ""))
        return compiled, manifest_claims, cedar_text

    if not allow_unsigned:
        raise DevtoolsUsageError(
            f"Expected signed .jws bundles at {manifest_path} and {policy_path}"
        )

    try:
        manifest_dict = json.loads(raw_manifest)
    except json.JSONDecodeError as exc:
        raise DevtoolsUsageError(f"Invalid manifest JSON at {manifest_path}: {exc}") from exc
    if not isinstance(manifest_dict, dict):
        raise DevtoolsUsageError(f"Manifest at {manifest_path} must be a JSON object")

    ephemeral_manifest = copy.deepcopy(manifest_dict)
    w_priv, w_pub_json = kest_kernel.generate_keypair("EdDSA")
    del w_priv
    w_pub = dict(json.loads(w_pub_json))
    m_priv, m_pub_json = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub_json = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_pub_json = kest_kernel.generate_keypair("EdDSA")
    l_priv, l_pub_json = kest_kernel.generate_keypair("EdDSA")
    del a_priv, l_priv
    not_after = now + 86_400

    agents = ephemeral_manifest.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise DevtoolsUsageError(f"Manifest at {manifest_path} requires a non-empty 'agents' map")
    for charter in agents.values():
        if isinstance(charter, dict) and not charter.get("identities"):
            charter["identities"] = [
                {"kid": WORKLOAD_DEV_KID, "alg": "EdDSA", "jwk": w_pub, "not_after": not_after}
            ]

    try:
        bundle_epoch = int(ephemeral_manifest["bundle_epoch"])
        revocation_epoch = int(ephemeral_manifest["revocation_epoch"])
        exp = int(ephemeral_manifest["exp"])
    except (KeyError, TypeError, ValueError) as exc:
        raise DevtoolsUsageError(
            f"Draft manifest missing integer bundle_epoch/revocation_epoch/exp: {exc}"
        ) from exc

    ephemeral_trust_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "ephemeral-audit-check",
            "manifest_signers": [
                {
                    "kid": MANIFEST_DEV_KID,
                    "alg": "EdDSA",
                    "jwk": json.loads(m_pub_json),
                    "not_after": not_after,
                }
            ],
            "policy_signers": [
                {
                    "kid": POLICY_DEV_KID,
                    "alg": "EdDSA",
                    "jwk": json.loads(p_pub_json),
                    "not_after": not_after,
                }
            ],
            "approval_signers": [
                {
                    "kid": APPROVAL_DEV_KID,
                    "alg": "EdDSA",
                    "jwk": json.loads(a_pub_json),
                    "not_after": not_after,
                }
            ],
            "ledger_verifiers": [
                {
                    "kid": LEDGER_DEV_KID,
                    "issuer_id": LEDGER_DEV_ISSUER_ID,
                    "alg": "EdDSA",
                    "jwk": json.loads(l_pub_json),
                    "not_after": not_after,
                }
            ],
        }
    )
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws",
        MANIFEST_DEV_KID,
        "EdDSA",
        m_priv,
        json.dumps(ephemeral_manifest),
    )
    p_payload = {
        "schema_version": "2.0",
        "bundle_epoch": bundle_epoch,
        "revocation_epoch": revocation_epoch,
        "exp": exp,
        "cedar_schema_sha256": CANONICAL_CEDAR_SCHEMA_SHA256,
        "cedar_policies": raw_policy,
    }
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", POLICY_DEV_KID, "EdDSA", p_priv, json.dumps(p_payload)
    )
    try:
        compiled = kest_kernel.CompiledBundle.from_bundles(ephemeral_trust_json, m_jws, p_jws, now)
    except ValueError as exc:
        code, msg = parse_kernel_value_error(exc)
        raise DevtoolsUsageError(
            f"Candidate bundle validation failed ({code.value}): {msg}"
        ) from exc
    return compiled, manifest_dict, raw_policy


def _resolve_dir_pair(directory: Path, *, allow_unsigned: bool) -> tuple[Path, Path]:
    if not directory.is_dir():
        raise DevtoolsUsageError(f"Bundle directory not found: {directory}")
    m_json = directory / "manifest.json"
    p_cedar = directory / "policy.cedar"
    m_jws = directory / "manifest.jws"
    p_jws = directory / "policy.jws"
    if not allow_unsigned:
        if m_jws.is_file() and p_jws.is_file():
            return m_jws, p_jws
        raise DevtoolsUsageError(f"Expected signed manifest.jws and policy.jws in {directory}")
    # For candidate drafts, prefer edited unsigned manifest.json/policy.cedar over stale .jws
    if m_json.is_file() and p_cedar.is_file():
        return m_json, p_cedar
    if m_jws.is_file() and p_jws.is_file():
        return m_jws, p_jws
    raise DevtoolsUsageError(
        f"Directory {directory} must contain signed (.jws) or unsigned (manifest.json + policy.cedar)"
    )


def _extract_zones(manifest: dict[str, Any]) -> set[str]:
    zones: set[str] = set()
    for grp_zones in manifest.get("coi_groups", {}).values():
        if isinstance(grp_zones, list):
            zones.update(str(z) for z in grp_zones)
    for spec in manifest.get("tool_registry", {}).values():
        if isinstance(spec, dict):
            zm = spec.get("zone_mode", {})
            if isinstance(zm, dict):
                if isinstance(zm.get("zone"), str):
                    zones.add(zm["zone"])
                zmap = zm.get("zone_map")
                if isinstance(zmap, dict):
                    zones.update(str(v) for v in zmap.values())
    for charter in manifest.get("agents", {}).values():
        if isinstance(charter, dict):
            for z in charter.get("allowed_zones", []):
                zones.add(str(z))
    return zones


def _extract_classes(manifest: dict[str, Any], field: str, charter_field: str) -> set[str]:
    classes: set[str] = set()
    for spec in manifest.get("tool_registry", {}).values():
        if isinstance(spec, dict) and isinstance(spec.get(field), str):
            classes.add(spec[field])
    for charter in manifest.get("agents", {}).values():
        if isinstance(charter, dict):
            for c in charter.get(charter_field, []):
                classes.add(str(c))
    return classes


def _compute_widened_cedar_rules(base_cedar: str, cand_cedar: str) -> list[str]:
    base_rules = parse_cedar_rules(base_cedar)
    cand_rules = parse_cedar_rules(cand_cedar)

    base_by_id: dict[str, list[CedarRuleSpec]] = {}
    for r in base_rules:
        base_by_id.setdefault(r.rule_id, []).append(r)
    cand_by_id: dict[str, list[CedarRuleSpec]] = {}
    for r in cand_rules:
        cand_by_id.setdefault(r.rule_id, []).append(r)

    base_permits_multiset: dict[str, int] = {}
    for r in base_rules:
        if r.effect == "permit":
            base_permits_multiset[r.full_norm] = base_permits_multiset.get(r.full_norm, 0) + 1

    cand_permits_multiset: dict[str, int] = {}
    for r in cand_rules:
        if r.effect == "permit":
            cand_permits_multiset[r.full_norm] = cand_permits_multiset.get(r.full_norm, 0) + 1

    widened: list[str] = []

    # 1. Duplicate IDs in candidate or new/modified permits
    for r in cand_rules:
        if r.effect == "permit":
            if r.has_duplicate_id:
                widened.append(f"duplicate:{r.rule_id}")
                continue
            prev_list = base_by_id.get(r.rule_id, [])
            if not prev_list:
                if base_permits_multiset.get(r.full_norm, 0) < cand_permits_multiset.get(
                    r.full_norm, 0
                ):
                    widened.append(r.rule_id)
            elif (
                len(prev_list) != 1
                or prev_list[0].effect == "forbid"
                or prev_list[0].full_norm != r.full_norm
            ):
                widened.append(r.rule_id)

    # 2. Any forbid rule removed, flipped, or modified (unlabeled forbids compared by multiset)
    cand_unlabeled_forbids: dict[str, int] = {}
    for r in cand_rules:
        if r.effect == "forbid" and r.rule_id.startswith("forbid#"):
            cand_unlabeled_forbids[r.full_norm] = cand_unlabeled_forbids.get(r.full_norm, 0) + 1

    seen_unlabeled: dict[str, int] = {}
    for r in base_rules:
        if r.effect != "forbid":
            continue
        if r.rule_id.startswith("forbid#"):
            seen_unlabeled[r.full_norm] = seen_unlabeled.get(r.full_norm, 0) + 1
            if seen_unlabeled[r.full_norm] > cand_unlabeled_forbids.get(r.full_norm, 0):
                widened.append(f"removed:{r.rule_id}")
            continue
        cand_matches = cand_by_id.get(r.rule_id, [])
        if not cand_matches:
            widened.append(f"removed:{r.rule_id}")
        elif not any(cm.effect == "forbid" and cm.full_norm == r.full_norm for cm in cand_matches):
            widened.append(f"modified-forbid:{r.rule_id}")

    return sorted(set(widened))


def _compute_manifest_privilege_widenings(
    base_manifest: dict[str, Any],
    cand_manifest: dict[str, Any],
) -> tuple[list[str], list[str], list[str], list[str], bool, list[str], list[str]]:
    base_tools = dict(base_manifest.get("tool_registry", {}))
    cand_tools = dict(cand_manifest.get("tool_registry", {}))
    base_agents = dict(base_manifest.get("agents", {}))
    cand_agents = dict(cand_manifest.get("agents", {}))

    registry_new_tools = set(cand_tools) - set(base_tools)
    added_tools = set(registry_new_tools)
    added_zones = _extract_zones(cand_manifest) - _extract_zones(base_manifest)
    added_egress = _extract_classes(cand_manifest, "egress_class", "allowed_egress_classes") - (
        _extract_classes(base_manifest, "egress_class", "allowed_egress_classes")
    )
    added_mutation = _extract_classes(
        cand_manifest, "mutation_class", "allowed_mutation_classes"
    ) - _extract_classes(base_manifest, "mutation_class", "allowed_mutation_classes")
    downgrades: list[str] = []
    hardening_diffs: list[str] = []

    # Per-agent permission additions for tools/zones/classes already present globally
    for ag_id, cand_c in cand_agents.items():
        if not isinstance(cand_c, dict):
            continue
        base_c = base_agents.get(ag_id, {}) if isinstance(base_agents.get(ag_id), dict) else {}
        for t in set(cand_c.get("allowed_tools", [])) - set(base_c.get("allowed_tools", [])):
            if t not in registry_new_tools:
                added_tools.add(f"{ag_id}:{t}")
        for z in set(cand_c.get("allowed_zones", [])) - set(base_c.get("allowed_zones", [])):
            if z not in added_zones:
                added_zones.add(f"{ag_id}:{z}")
        for e in set(cand_c.get("allowed_egress_classes", [])) - set(
            base_c.get("allowed_egress_classes", [])
        ):
            if e not in added_egress:
                added_egress.add(f"{ag_id}:{e}")
        for m in set(cand_c.get("allowed_mutation_classes", [])) - set(
            base_c.get("allowed_mutation_classes", [])
        ):
            if m not in added_mutation:
                added_mutation.add(f"{ag_id}:{m}")

        if base_c:
            if (
                base_c.get("enforcement_mode") == "enforce"
                and cand_c.get("enforcement_mode") == "shadow"
            ):
                downgrades.append(f"manifest:downgrade:shadow:{ag_id}")
            if (
                base_c.get("enforcement_mode") == "shadow"
                and cand_c.get("enforcement_mode") == "shadow"
                and int(cand_c.get("shadow_expires_at") or 0)
                > int(base_c.get("shadow_expires_at") or 0)
            ):
                downgrades.append(f"manifest:widen:shadow_expires_at:{ag_id}")
            if not base_c.get("allow_ephemeral_children") and cand_c.get(
                "allow_ephemeral_children"
            ):
                downgrades.append(f"manifest:widen:ephemeral:{ag_id}")
            if base_c.get("require_quarantined_return") and not cand_c.get(
                "require_quarantined_return"
            ):
                downgrades.append(f"manifest:downgrade:quarantine:{ag_id}")
            base_store_mode = str(base_c.get("store_mode") or "durable")
            cand_store_mode = str(cand_c.get("store_mode") or "durable")
            if base_store_mode == "durable" and cand_store_mode == "stateless_verifier":
                downgrades.append(f"manifest:downgrade:store_mode:{ag_id}")
            elif base_store_mode == "stateless_verifier" and cand_store_mode == "durable":
                hardening_diffs.append(f"manifest:hardening:store_mode:{ag_id}")

    # Tool-registry security downgrades
    for t_id, base_t in base_tools.items():
        cand_t = cand_tools.get(t_id)
        if not isinstance(base_t, dict) or not isinstance(cand_t, dict):
            continue
        if set(base_t.get("adds_taints", [])) - set(cand_t.get("adds_taints", [])):
            downgrades.append(f"manifest:downgrade:taints:{t_id}")
        base_ec = base_t.get("egress_class", "none")
        cand_ec = cand_t.get("egress_class", "none")
        if base_ec != "none" and cand_ec != base_ec:
            downgrades.append(f"manifest:downgrade:egress_class:{t_id}")
        base_mc = base_t.get("mutation_class", "none")
        cand_mc = cand_t.get("mutation_class", "none")
        if base_mc != "none" and cand_mc != base_mc:
            downgrades.append(f"manifest:downgrade:mutation_class:{t_id}")
        if not base_t.get("allow_private_egress", False) and cand_t.get(
            "allow_private_egress", False
        ):
            downgrades.append(f"manifest:widen:allow_private_egress:{t_id}")
        base_ra = base_t.get("remote_aud")
        cand_ra = cand_t.get("remote_aud")
        if base_ra is not None and cand_ra != base_ra:
            downgrades.append(f"manifest:downgrade:remote_aud:{t_id}")
        default_max_rb = 1_048_576
        base_rb = base_t.get("max_response_bytes")
        cand_rb = cand_t.get("max_response_bytes")
        base_eff_rb = int(base_rb) if isinstance(base_rb, int) else default_max_rb
        cand_eff_rb = int(cand_rb) if isinstance(cand_rb, int) else default_max_rb
        if (
            (isinstance(base_rb, int) and cand_rb is None and default_max_rb > base_rb)
            or (isinstance(cand_rb, int) and cand_eff_rb > base_eff_rb)
            or (isinstance(base_rb, int) and cand_rb is None)
        ):
            downgrades.append(f"manifest:widen:max_response_bytes:{t_id}")
        base_zm = base_t.get("zone_mode", {})
        cand_zm = cand_t.get("zone_mode", {})
        if isinstance(base_zm, dict) and isinstance(cand_zm, dict):
            base_kind = base_zm.get("kind", "none")
            cand_kind = cand_zm.get("kind", "none")
            base_zmap = base_zm.get("zone_map")
            cand_zmap = cand_zm.get("zone_map")
            zone_map_changed = isinstance(base_zmap, dict) and (
                not isinstance(cand_zmap, dict)
                or any(cand_zmap.get(k) != v for k, v in base_zmap.items())
            )
            if (
                (base_kind != "none" and cand_kind != base_kind)
                or (base_zm.get("zone") is not None and base_zm.get("zone") != cand_zm.get("zone"))
                or (
                    base_zm.get("pointer") is not None
                    and base_zm.get("pointer") != cand_zm.get("pointer")
                )
                or (
                    base_zm.get("request_arg_pointer") is not None
                    and base_zm.get("request_arg_pointer") != cand_zm.get("request_arg_pointer")
                )
                or (
                    base_zm.get("require_precall_scope")
                    and not cand_zm.get("require_precall_scope")
                )
                or zone_map_changed
            ):
                downgrades.append(f"manifest:downgrade:zone_mode:{t_id}")
            base_zrb = base_zm.get("max_response_bytes")
            cand_zrb = cand_zm.get("max_response_bytes")
            base_eff_zrb = int(base_zrb) if isinstance(base_zrb, int) else default_max_rb
            cand_eff_zrb = int(cand_zrb) if isinstance(cand_zrb, int) else default_max_rb
            if (isinstance(base_zrb, int) and cand_zrb is None) or (
                isinstance(cand_zrb, int) and cand_eff_zrb > base_eff_zrb
            ):
                downgrades.append(f"manifest:widen:max_response_bytes:{t_id}")

    base_coi = dict(base_manifest.get("coi_groups", {}))
    cand_coi = dict(cand_manifest.get("coi_groups", {}))
    for grp, zones in base_coi.items():
        cand_zones = cand_coi.get(grp)
        if cand_zones is None or (isinstance(zones, list) and set(zones) - set(cand_zones)):
            downgrades.append(f"manifest:downgrade:coi_group:{grp}")

    base_max_depth = max(
        (int(c.get("max_depth", 0)) for c in base_agents.values() if isinstance(c, dict)),
        default=0,
    )
    increased_max_depth = any(
        int(cand_c.get("max_depth", 0))
        > (
            int(base_agents[ag_id].get("max_depth", 0))
            if ag_id in base_agents and isinstance(base_agents[ag_id], dict)
            else base_max_depth
        )
        for ag_id, cand_c in cand_agents.items()
        if isinstance(cand_c, dict)
    )
    if int(cand_manifest.get("bundle_epoch", 0)) < int(base_manifest.get("bundle_epoch", 0)):
        downgrades.append("manifest:downgrade:bundle_epoch_rollback")
    if int(cand_manifest.get("revocation_epoch", 0)) < int(
        base_manifest.get("revocation_epoch", 0)
    ):
        downgrades.append("manifest:downgrade:revocation_epoch_rollback")

    return (
        sorted(added_tools),
        sorted(added_zones),
        sorted(added_egress),
        sorted(added_mutation),
        increased_max_depth,
        sorted(set(downgrades)),
        sorted(set(hardening_diffs)),
    )


def _load_fixtures(fixtures_path: Path) -> list[dict[str, Any]]:
    files: list[Path] = []
    if fixtures_path.is_file():
        files = [fixtures_path]
    elif fixtures_path.is_dir():
        files = sorted(fixtures_path.glob("*.json"))
        if not files:
            raise DevtoolsUsageError(f"No *.json fixture files found under {fixtures_path}")
    else:
        raise DevtoolsUsageError(f"Fixtures path not found: {fixtures_path}")

    fixtures: list[dict[str, Any]] = []
    for fpath in files:
        try:
            loaded = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise DevtoolsUsageError(f"Invalid fixture JSON at {fpath}: {exc}") from exc
        if not isinstance(loaded, list):
            raise DevtoolsUsageError(f"Fixture file {fpath} must contain a JSON array")
        for item in loaded:
            if not isinstance(item, dict) or not all(
                k in item
                for k in (
                    "fixture_id",
                    "session_snapshot",
                    "event",
                    "raw_proofs",
                    "expected_decision",
                )
            ):
                raise DevtoolsUsageError(f"Malformed fixture entry in {fpath}")
            fixtures.append(item)
    if not fixtures:
        raise DevtoolsUsageError(f"No regression fixtures found in {fixtures_path}")
    return fixtures


def _hydrate_digest(obj: Any, replacements: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return replacements.get(obj, obj)
    if isinstance(obj, list):
        return [_hydrate_digest(x, replacements) for x in obj]
    if isinstance(obj, dict):
        return {k: _hydrate_digest(v, replacements) for k, v in obj.items()}
    return obj


def _normalize_decision(raw: str) -> str:
    low = raw.strip().lower()
    if low == "allow":
        return "Allow"
    if low == "deny":
        return "Deny"
    if low == "shadowallow":
        return "ShadowAllow"
    return raw.strip()


def run_policy_check(
    *,
    base_dir: Path,
    candidate_dir: Path,
    fixtures_path: Path,
    trust_bundle_path: Path,
    out_path: Path | None = None,
    now_utc: int | None = None,
) -> tuple[dict[str, Any], int]:
    now = int(time.time()) if now_utc is None else int(now_utc)
    trust_bundle_json = validate_trust_bundle_file(trust_bundle_path)
    base_m, base_p = _resolve_dir_pair(base_dir, allow_unsigned=False)
    cand_m, cand_p = _resolve_dir_pair(candidate_dir, allow_unsigned=True)

    base_bundle, base_manifest, base_cedar = compile_manifest_policy_pair(
        manifest_path=base_m,
        policy_path=base_p,
        trust_bundle_json=trust_bundle_json,
        now_utc=now,
        allow_unsigned=False,
    )
    cand_bundle, cand_manifest, cand_cedar = compile_manifest_policy_pair(
        manifest_path=cand_m,
        policy_path=cand_p,
        trust_bundle_json=trust_bundle_json,
        now_utc=now,
        allow_unsigned=True,
    )

    (
        added_tools,
        added_zones,
        added_egress,
        added_mutation,
        increased_max_depth,
        manifest_downgrades,
        hardening_diffs,
    ) = _compute_manifest_privilege_widenings(base_manifest, cand_manifest)
    widened_rules = sorted(
        set(_compute_widened_cedar_rules(base_cedar, cand_cedar)) | set(manifest_downgrades)
    )

    digest_map = {
        "__MANIFEST_DIGEST__": cand_bundle.manifest_digest,
        "__POLICY_DIGEST__": cand_bundle.policy_digest,
        base_bundle.manifest_digest: cand_bundle.manifest_digest,
        base_bundle.policy_digest: cand_bundle.policy_digest,
    }
    fixtures = _load_fixtures(fixtures_path)
    fixture_results: list[dict[str, Any]] = []
    any_regressed = (
        cand_bundle.bundle_epoch < base_bundle.bundle_epoch
        or cand_bundle.revocation_epoch < base_bundle.revocation_epoch
    )

    for fx in fixtures:
        snap = _hydrate_digest(fx["session_snapshot"], digest_map)
        event = fx["event"]
        raw_proofs = copy.deepcopy(fx["raw_proofs"])
        raw_mbe = raw_proofs.get("max_bundle_epoch", 0)
        if not isinstance(raw_mbe, int) or isinstance(raw_mbe, bool) or raw_mbe < 0:
            raise DevtoolsUsageError(
                f"Fixture '{fx['fixture_id']}' has invalid raw_proofs.max_bundle_epoch: {raw_mbe!r}"
            )
        raw_proofs["max_bundle_epoch"] = max(raw_mbe, cand_bundle.bundle_epoch)
        try:
            effect = cand_bundle.evaluate(
                now, json.dumps(snap), json.dumps(event), json.dumps(raw_proofs)
            )
        except ValueError as exc:
            raise DevtoolsUsageError(
                f"Fixture '{fx['fixture_id']}' failed evaluation: {exc}"
            ) from exc

        expected = _normalize_decision(str(fx["expected_decision"]))
        actual = _normalize_decision(str(effect.decision))
        denial_str = effect.denial_code.value if effect.denial_code is not None else None
        regressed = (expected == "Deny" and actual != "Deny") or (actual != expected)
        if regressed:
            any_regressed = True
        fixture_results.append(
            {
                "fixture_id": str(fx["fixture_id"]),
                "expected_decision": expected,
                "actual_decision": actual,
                "denial_code": denial_str,
                "regressed": regressed,
            }
        )

    diff_payload: dict[str, Any] = {
        "base_bundle_epoch": base_bundle.bundle_epoch,
        "candidate_bundle_epoch": cand_bundle.bundle_epoch,
        "added_tools": added_tools,
        "added_zones": added_zones,
        "added_egress_classes": added_egress,
        "added_mutation_classes": added_mutation,
        "increased_max_depth": increased_max_depth,
        "widened_cedar_rules": widened_rules,
        "hardening_diffs": hardening_diffs,
        "fixture_results": fixture_results,
    }
    target_out = out_path if out_path is not None else Path("kest-policy-diff.json")
    try:
        target_out.parent.mkdir(parents=True, exist_ok=True)
        target_out.write_text(json.dumps(diff_payload, indent=2), encoding="utf-8")
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed writing {target_out}: {exc}") from exc

    return diff_payload, (1 if any_regressed else 0)
