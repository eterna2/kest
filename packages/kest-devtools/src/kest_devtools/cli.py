from __future__ import annotations

import json
import subprocess
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer

from kest_devtools.audit.policy_check import run_policy_check
from kest_devtools.audit.static_scan import run_static_audit
from kest_devtools.explain import explain_session
from kest_devtools.keygen import DevtoolsUsageError, run_dev_keygen
from kest_devtools.skills_install import install_skills
from kest_devtools.verify import verify_ledger_files, verify_manifest_file


class HarnessName(StrEnum):
    ANTIGRAVITY = "antigravity"
    CLAUDE = "claude"
    CURSOR = "cursor"
    CODEX = "codex"


app = typer.Typer(
    name="kest",
    no_args_is_help=True,
    add_completion=False,
    help="Kest v2 developer tooling, offline verification, and customer skills.",
)
manifest_app = typer.Typer(
    name="manifest",
    no_args_is_help=True,
    help="Verify signed Agent Manifest and Cedar policy bundles.",
)
skills_app = typer.Typer(
    name="skills",
    no_args_is_help=True,
    help="Install shipped Kest v2 customer skills into local agent harnesses.",
)
policy_app = typer.Typer(
    name="policy",
    no_args_is_help=True,
    help="Diff unsigned candidate policy bundles and replay golden security fixtures.",
)
audit_app = typer.Typer(
    name="audit",
    no_args_is_help=True,
    help="Static and runtime integration verification audits.",
)
app.add_typer(manifest_app, name="manifest")
app.add_typer(skills_app, name="skills")
app.add_typer(policy_app, name="policy")
app.add_typer(audit_app, name="audit")


def _emit_json(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(payload, indent=2))


def _abort_usage(exc: DevtoolsUsageError) -> None:
    typer.echo(f"error: {exc}", err=True)
    raise typer.Exit(code=2) from exc


@app.command("dev-keygen")
def dev_keygen_cmd(
    out: Annotated[
        Path, typer.Option(..., "--out", help="Output directory for local dev keys and bundles.")
    ],
    bundle_id: Annotated[
        str, typer.Option("--bundle-id", help="TrustBundle identifier.")
    ] = "dev-local",
    sign_dir: Annotated[
        Path | None,
        typer.Option(
            "--sign-dir",
            help="Optional directory with unsigned manifest.json and policy.cedar to sign into --out.",
        ),
    ] = None,
) -> None:
    """Generate local EdDSA dev keys, TrustBundle, and optionally sign unsigned template bundles."""
    try:
        summary = run_dev_keygen(out_dir=out, bundle_id=bundle_id, sign_dir=sign_dir)
    except DevtoolsUsageError as exc:
        _abort_usage(exc)
        return
    _emit_json(summary)


@app.command("verify")
def verify_cmd(
    ledger: Annotated[
        list[Path],
        typer.Option(
            ...,
            "--ledger",
            help="Path(s) to primary Kest SQLite ledger (.db) file(s) or rotated directory.",
        ),
    ],
    trust_bundle: Annotated[
        Path, typer.Option(..., "--trust-bundle", help="Path to TrustBundle JSON.")
    ],
    witness_ledger: Annotated[
        list[Path] | None,
        typer.Option(
            "--witness-ledger",
            help="Optional peer SQLite ledger(s) or directories for cross-service tail-truncation verification.",
        ),
    ] = None,
    allow_archived_prefix: Annotated[
        bool,
        typer.Option(
            "--allow-archived-prefix",
            help="Allow verification when earlier generations (including gen-000001) were archived and unlinked.",
        ),
    ] = False,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable verification summary on stdout."),
    ] = False,
) -> None:
    """Verify SQLite ledger JWS signatures, per-session Merkle DAGs, and peer witness tails offline."""
    try:
        report, exit_code = verify_ledger_files(
            ledger_path=ledger[0] if len(ledger) == 1 else ledger,
            trust_bundle_path=trust_bundle,
            witness_paths=witness_ledger or [],
            allow_archived_prefix=allow_archived_prefix,
        )
    except DevtoolsUsageError as exc:
        _abort_usage(exc)
        return

    if json_out:
        _emit_json(report)
    else:
        status = "VERIFIED" if report["merkle_verified"] else "FAILED"
        typer.echo(
            f"ledger {status}: entries={report['verified_entries']} "
            f"sessions={report['sessions_verified']} segments={report['segments_verified']} "
            f"failures={len(report['failures'])}"
        )
    raise typer.Exit(code=exit_code)


@app.command("explain")
def explain_cmd(
    ledger: Annotated[
        list[Path],
        typer.Option(
            ...,
            "--ledger",
            help="Path(s) to Kest SQLite ledger (.db) file(s) or rotated directory.",
        ),
    ],
    session_id: Annotated[
        str, typer.Option(..., "--session-id", help="Session identifier to explain.")
    ],
    trust_bundle: Annotated[
        Path, typer.Option(..., "--trust-bundle", help="Path to TrustBundle JSON.")
    ],
    limit: Annotated[
        int | None,
        typer.Option("--limit", help="Maximum number of events to emit in the JSON events list."),
    ] = None,
    allow_archived_prefix: Annotated[
        bool,
        typer.Option(
            "--allow-archived-prefix",
            help="Allow explanation when earlier generations (including gen-000001) were archived and unlinked.",
        ),
    ] = False,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit bounded payload-free causal summary on stdout."),
    ] = False,
) -> None:
    """Reconstruct an offline payload-free causal timeline for a Kest session."""
    try:
        payload, exit_code = explain_session(
            ledger_path=ledger[0] if len(ledger) == 1 else ledger,
            session_id=session_id,
            trust_bundle_path=trust_bundle,
            limit=limit,
            allow_archived_prefix=allow_archived_prefix,
        )
    except DevtoolsUsageError as exc:
        _abort_usage(exc)
        return

    if json_out:
        _emit_json(payload)
    else:
        summary = payload["causal_summary"]
        typer.echo(
            f"session={session_id} events={len(payload['events'])} "
            f"denial={summary['denial_code']} first_untrusted={summary['first_untrusted_entry_id']}"
        )
    raise typer.Exit(code=exit_code)


@manifest_app.command("verify")
def manifest_verify_cmd(
    manifest: Annotated[Path, typer.Option(..., "--manifest", help="Path to signed manifest.jws.")],
    trust_bundle: Annotated[
        Path, typer.Option(..., "--trust-bundle", help="Path to TrustBundle JSON.")
    ],
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy", help="Optional path to signed policy.jws for Cedar compilation check."
        ),
    ] = None,
    agent: Annotated[
        str | None,
        typer.Option("--agent", help="Optional agent_id filter and charter expiry check."),
    ] = None,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable verification result on stdout."),
    ] = False,
) -> None:
    """Verify a signed Agent Manifest (and optional Cedar policy bundle) offline."""
    try:
        payload, exit_code = verify_manifest_file(
            manifest_path=manifest,
            trust_bundle_path=trust_bundle,
            policy_path=policy,
            agent_id=agent,
        )
    except DevtoolsUsageError as exc:
        _abort_usage(exc)
        return

    if json_out:
        _emit_json(payload)
    else:
        status = "VALID" if payload["valid"] else f"INVALID ({payload['error_code']})"
        typer.echo(f"manifest {status} epoch={payload['bundle_epoch']}")
    raise typer.Exit(code=exit_code)


@skills_app.command("install")
def skills_install_cmd(
    harness: Annotated[
        HarnessName,
        typer.Option(
            ..., "--harness", help="Target harness: antigravity | claude | cursor | codex."
        ),
    ],
    dest: Annotated[
        Path, typer.Option(..., "--dest", help="Repository root destination directory.")
    ],
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite previously installed Kest customer skills.")
    ] = False,
) -> None:
    """Copy shipped Kest customer skills into harness skill directory with SHA-256 checksums."""
    try:
        summary = install_skills(harness=harness.value, dest_root=dest, force=force)
    except DevtoolsUsageError as exc:
        _abort_usage(exc)
        return
    _emit_json(summary)


@policy_app.command("check")
def policy_check_cmd(
    base: Annotated[
        Path, typer.Option(..., "--base", help="Directory containing signed base bundles.")
    ],
    candidate: Annotated[
        Path,
        typer.Option(..., "--candidate", help="Directory containing candidate policy/manifest."),
    ],
    fixtures: Annotated[
        Path,
        typer.Option(..., "--fixtures", help="Path to golden fixtures JSON file or directory."),
    ],
    trust_bundle: Annotated[
        Path, typer.Option(..., "--trust-bundle", help="Path to TrustBundle JSON.")
    ],
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Output path for kest-policy-diff.json."),
    ] = None,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable policy diff and fixture results."),
    ] = False,
) -> None:
    """Compare signed base vs candidate bundles and replay golden security fixtures."""
    try:
        report, exit_code = run_policy_check(
            base_dir=base,
            candidate_dir=candidate,
            fixtures_path=fixtures,
            trust_bundle_path=trust_bundle,
            out_path=out,
        )
    except DevtoolsUsageError as exc:
        _abort_usage(exc)
        return

    if json_out:
        _emit_json(report)
    else:
        typer.echo(
            f"policy-check epoch {report['base_bundle_epoch']}->{report['candidate_bundle_epoch']} "
            f"fixtures={len(report['fixture_results'])} exit={exit_code}"
        )
    raise typer.Exit(code=exit_code)


@audit_app.command("static")
def audit_static_cmd(
    target: Annotated[
        Path, typer.Option(..., "--target", help="Target Python repository/package directory.")
    ],
    manifest: Annotated[
        Path, typer.Option(..., "--manifest", help="Path to manifest.json or manifest.jws.")
    ],
    policy: Annotated[
        Path, typer.Option(..., "--policy", help="Path to policy.cedar or policy.jws.")
    ],
    inventory: Annotated[
        Path | None,
        typer.Option("--inventory", help="Output path for kest-inventory.json."),
    ] = None,
    trust_bundle: Annotated[
        Path | None,
        typer.Option("--trust-bundle", help="Optional TrustBundle JSON when passing signed .jws."),
    ] = None,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable static audit findings on stdout."),
    ] = False,
) -> None:
    """Audit repository integration wrappers, manifest classifications, and banned egress APIs."""
    try:
        report, exit_code = run_static_audit(
            target_dir=target,
            manifest_path=manifest,
            policy_path=policy,
            inventory_path=inventory,
            trust_bundle_path=trust_bundle,
        )
    except DevtoolsUsageError as exc:
        _abort_usage(exc)
        return

    if json_out:
        _emit_json(report)
    else:
        typer.echo(
            f"audit-static unwrapped={report['unwrapped_tools']} "
            f"unclassified={report['unclassified_tools']} findings={len(report['findings'])}"
        )
    raise typer.Exit(code=exit_code)


@audit_app.command(
    "runtime",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def audit_runtime_cmd(ctx: typer.Context) -> None:
    """Run pytest with kest_devtools.audit.runtime_tripwire enabled."""
    args_list = list(ctx.args)
    for idx, arg in enumerate(args_list):
        if arg == "--noconftest":
            _abort_usage(DevtoolsUsageError("Refusing '--noconftest' during kest audit runtime"))
            return
        if arg.startswith(("-p", "--plugin=")) and "no:" in arg and "runtime_tripwire" in arg:
            _abort_usage(
                DevtoolsUsageError("Refusing to disable runtime_tripwire plugin during audit")
            )
            return
        if arg in ("-p", "--plugin") and idx + 1 < len(args_list):
            nxt = args_list[idx + 1]
            if "no:" in nxt and "runtime_tripwire" in nxt:
                _abort_usage(
                    DevtoolsUsageError("Refusing to disable runtime_tripwire plugin during audit")
                )
                return

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-p",
        "kest_devtools.audit.runtime_tripwire",
        *args_list,
    ]
    proc = subprocess.run(cmd, check=False)  # noqa: S603 - invokes trusted sys.executable -m pytest
    raise typer.Exit(code=proc.returncode)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
