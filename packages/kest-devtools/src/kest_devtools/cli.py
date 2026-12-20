from __future__ import annotations

import json
import subprocess
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
from kest_runtime.stores._postgres_schema import (
    render_postgres_schema_sql,
    validate_pg_schema_name,
)

from kest_devtools.audit.policy_check import run_policy_check
from kest_devtools.audit.static_scan import run_static_audit
from kest_devtools.explain import (
    explain_jsonl_session,
    explain_postgres_session,
    explain_session,
)
from kest_devtools.keygen import DevtoolsUsageError, run_dev_keygen
from kest_devtools.skills_install import install_skills
from kest_devtools.verify import (
    verify_jsonl_ledger,
    verify_ledger_files,
    verify_manifest_file,
    verify_postgres_ledger,
)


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
db_app = typer.Typer(
    name="db",
    no_args_is_help=True,
    help="Emit database schema DDL for external Kest stores.",
)
app.add_typer(manifest_app, name="manifest")
app.add_typer(skills_app, name="skills")
app.add_typer(policy_app, name="policy")
app.add_typer(audit_app, name="audit")
app.add_typer(db_app, name="db")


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
    trust_bundle: Annotated[
        Path, typer.Option(..., "--trust-bundle", help="Path to TrustBundle JSON.")
    ],
    ledger: Annotated[
        list[Path] | None,
        typer.Option(
            "--ledger",
            help="Path(s) to primary Kest SQLite ledger (.db) file(s) or rotated directory.",
        ),
    ] = None,
    pg_dsn_env: Annotated[
        str | None,
        typer.Option(
            "--pg-dsn-env",
            help="Environment variable name holding a read-only PostgreSQL DSN (no raw passwords on argv).",
        ),
    ] = None,
    jsonl: Annotated[
        Path | None,
        typer.Option(
            "--jsonl",
            help="Seekable regular JSONL export file produced from ledger_entries (row_to_json).",
        ),
    ] = None,
    schema: Annotated[
        str | None,
        typer.Option(
            "--schema",
            help="PostgreSQL schema name (default 'kest' when a PostgreSQL source is supplied).",
        ),
    ] = None,
    witness_schema: Annotated[
        str | None,
        typer.Option(
            "--witness-schema",
            help="PostgreSQL schema name for --witness-pg-dsn-env (defaults to effective --schema).",
        ),
    ] = None,
    agent_id: Annotated[
        str | None,
        typer.Option(
            "--agent-id",
            help="Scope PostgreSQL/JSONL verification to a single agent_id partition.",
        ),
    ] = None,
    session_id: Annotated[
        str | None,
        typer.Option(
            "--session-id",
            help="Scope PostgreSQL/JSONL verification to a single session_id.",
        ),
    ] = None,
    since: Annotated[
        int | None,
        typer.Option(
            "--since",
            help="Inclusive lower created_at_utc Unix-seconds bound (sets completeness_scope=intra_session_only).",
        ),
    ] = None,
    until: Annotated[
        int | None,
        typer.Option(
            "--until",
            help="Inclusive upper created_at_utc Unix-seconds bound (sets completeness_scope=intra_session_only).",
        ),
    ] = None,
    session_state_jsonl: Annotated[
        Path | None,
        typer.Option(
            "--session-state-jsonl",
            help="Optional session_state JSONL export for active-head verification with --jsonl.",
        ),
    ] = None,
    unpersisted_heads_jsonl: Annotated[
        Path | None,
        typer.Option(
            "--unpersisted-heads-jsonl",
            help="Optional unpersisted_handoff_heads JSONL export (requires --session-state-jsonl).",
        ),
    ] = None,
    witness_ledger: Annotated[
        list[Path] | None,
        typer.Option(
            "--witness-ledger",
            help="Optional peer SQLite ledger(s) or directories for cross-service tail-truncation verification.",
        ),
    ] = None,
    witness_pg_dsn_env: Annotated[
        list[str] | None,
        typer.Option(
            "--witness-pg-dsn-env",
            help="Repeatable env var name holding a read-only witness PostgreSQL DSN.",
        ),
    ] = None,
    witness_jsonl: Annotated[
        list[Path] | None,
        typer.Option(
            "--witness-jsonl",
            help="Repeatable seekable witness JSONL ledger export file.",
        ),
    ] = None,
    witness_agent_id: Annotated[
        list[str] | None,
        typer.Option(
            "--witness-agent-id",
            help="Repeatable agent_id filter restricting candidate witness partitions on PG/JSONL.",
        ),
    ] = None,
    allow_archived_prefix: Annotated[
        bool,
        typer.Option(
            "--allow-archived-prefix",
            help="Allow verification when earlier generations or partitions were archived.",
        ),
    ] = False,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable verification summary on stdout."),
    ] = False,
) -> None:
    """Verify ledger JWS signatures, per-session Merkle DAGs, and peer witness tails.

    Note: checking mutable session_state detects accidental partial exports and
    active-session tail drops; whole-session deletion and full-database rollback
    defense require external immutable log shipping.
    """
    primary_modes = (
        (1 if ledger else 0)
        + (1 if pg_dsn_env is not None else 0)
        + (1 if jsonl is not None else 0)
    )
    if primary_modes != 1:
        _abort_usage(
            DevtoolsUsageError(
                "Specify exactly one primary source: --ledger, --pg-dsn-env, or --jsonl"
            )
        )
        return

    w_pg_envs = list(witness_pg_dsn_env or ())
    w_jsonls = list(witness_jsonl or ())
    w_sqlites = list(witness_ledger or ())
    w_agents = list(witness_agent_id or ())
    has_any_pg = pg_dsn_env is not None or bool(w_pg_envs)
    has_any_pg_or_jsonl = has_any_pg or jsonl is not None or bool(w_jsonls)

    if schema is not None and not has_any_pg:
        _abort_usage(DevtoolsUsageError("--schema requires --pg-dsn-env or --witness-pg-dsn-env"))
        return
    if witness_schema is not None and not w_pg_envs:
        _abort_usage(DevtoolsUsageError("--witness-schema requires --witness-pg-dsn-env"))
        return
    if w_agents and not has_any_pg_or_jsonl:
        _abort_usage(DevtoolsUsageError("--witness-agent-id requires a PostgreSQL or JSONL source"))
        return
    if (since is not None or until is not None) and ledger is not None:
        _abort_usage(
            DevtoolsUsageError("--since/--until are valid only with --pg-dsn-env or --jsonl")
        )
        return
    if since is not None and since < 0:
        _abort_usage(DevtoolsUsageError("--since must be >= 0"))
        return
    if until is not None and until < 0:
        _abort_usage(DevtoolsUsageError("--until must be >= 0"))
        return
    if since is not None and until is not None and since > until:
        _abort_usage(DevtoolsUsageError("--since must be <= --until"))
        return
    if (agent_id is not None or session_id is not None) and ledger is not None:
        _abort_usage(
            DevtoolsUsageError(
                "--agent-id/--session-id are valid only with --pg-dsn-env or --jsonl"
            )
        )
        return
    if (session_state_jsonl is not None or unpersisted_heads_jsonl is not None) and jsonl is None:
        _abort_usage(
            DevtoolsUsageError(
                "--session-state-jsonl and --unpersisted-heads-jsonl require --jsonl"
            )
        )
        return
    if unpersisted_heads_jsonl is not None and session_state_jsonl is None:
        _abort_usage(DevtoolsUsageError("--unpersisted-heads-jsonl requires --session-state-jsonl"))
        return

    try:
        if ledger:
            report, exit_code = verify_ledger_files(
                ledger_path=ledger[0] if len(ledger) == 1 else ledger,
                trust_bundle_path=trust_bundle,
                witness_paths=w_sqlites,
                witness_pg_dsn_envs=w_pg_envs,
                witness_schema=witness_schema if witness_schema is not None else schema,
                witness_jsonl_paths=w_jsonls,
                witness_agent_ids=w_agents,
                allow_archived_prefix=allow_archived_prefix,
            )
        elif pg_dsn_env is not None:
            eff_schema = schema if schema is not None else "kest"
            report, exit_code = verify_postgres_ledger(
                pg_dsn_env=pg_dsn_env,
                schema=eff_schema,
                trust_bundle_path=trust_bundle,
                agent_id=agent_id,
                session_id=session_id,
                since=since,
                until=until,
                witness_pg_dsn_envs=w_pg_envs,
                witness_schema=witness_schema,
                witness_jsonl_paths=w_jsonls,
                witness_sqlite_paths=w_sqlites,
                witness_agent_ids=w_agents,
                allow_archived_prefix=allow_archived_prefix,
            )
        else:
            if jsonl is None:
                _abort_usage(
                    DevtoolsUsageError(
                        "Specify exactly one primary source: --ledger, --pg-dsn-env, or --jsonl"
                    )
                )
                return
            report, exit_code = verify_jsonl_ledger(
                jsonl_path=jsonl,
                trust_bundle_path=trust_bundle,
                session_state_jsonl_path=session_state_jsonl,
                unpersisted_heads_jsonl_path=unpersisted_heads_jsonl,
                agent_id=agent_id,
                session_id=session_id,
                since=since,
                until=until,
                witness_pg_dsn_envs=w_pg_envs,
                witness_schema=witness_schema if witness_schema is not None else schema,
                witness_jsonl_paths=w_jsonls,
                witness_sqlite_paths=w_sqlites,
                witness_agent_ids=w_agents,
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
            f"scope={report.get('completeness_scope', 'intra_session_only')} "
            f"failures={len(report['failures'])}"
        )
    raise typer.Exit(code=exit_code)


@app.command("explain")
def explain_cmd(
    session_id: Annotated[
        str, typer.Option(..., "--session-id", help="Session identifier to explain.")
    ],
    trust_bundle: Annotated[
        Path, typer.Option(..., "--trust-bundle", help="Path to TrustBundle JSON.")
    ],
    ledger: Annotated[
        list[Path] | None,
        typer.Option(
            "--ledger",
            help="Path(s) to Kest SQLite ledger (.db) file(s) or rotated directory.",
        ),
    ] = None,
    pg_dsn_env: Annotated[
        str | None,
        typer.Option(
            "--pg-dsn-env",
            help="Environment variable name holding a read-only PostgreSQL DSN.",
        ),
    ] = None,
    jsonl: Annotated[
        Path | None,
        typer.Option(
            "--jsonl",
            help="Seekable regular JSONL export file produced from ledger_entries.",
        ),
    ] = None,
    schema: Annotated[
        str | None,
        typer.Option("--schema", help="PostgreSQL schema name (default 'kest')."),
    ] = None,
    session_state_jsonl: Annotated[
        Path | None,
        typer.Option(
            "--session-state-jsonl",
            help="Optional session_state JSONL export for taint/CoI attribution with --jsonl.",
        ),
    ] = None,
    agent_id: Annotated[
        str | None,
        typer.Option(
            "--agent-id",
            help="Optional agent_id filter when explaining PostgreSQL or JSONL ledgers.",
        ),
    ] = None,
    limit: Annotated[
        int | None,
        typer.Option("--limit", help="Maximum number of events to emit in the JSON events list."),
    ] = None,
    allow_archived_prefix: Annotated[
        bool,
        typer.Option(
            "--allow-archived-prefix",
            help="Allow explanation when earlier generations or partitions were archived.",
        ),
    ] = False,
    json_out: Annotated[
        bool,
        typer.Option("--json", help="Emit bounded payload-free causal summary on stdout."),
    ] = False,
) -> None:
    """Reconstruct a payload-free causal timeline for a Kest session."""
    primary_modes = (
        (1 if ledger else 0)
        + (1 if pg_dsn_env is not None else 0)
        + (1 if jsonl is not None else 0)
    )
    if primary_modes != 1:
        _abort_usage(
            DevtoolsUsageError(
                "Specify exactly one primary source: --ledger, --pg-dsn-env, or --jsonl"
            )
        )
        return
    if schema is not None and pg_dsn_env is None:
        _abort_usage(DevtoolsUsageError("--schema requires --pg-dsn-env"))
        return
    if session_state_jsonl is not None and jsonl is None:
        _abort_usage(DevtoolsUsageError("--session-state-jsonl requires --jsonl"))
        return
    if agent_id is not None and ledger is not None:
        _abort_usage(DevtoolsUsageError("--agent-id requires --pg-dsn-env or --jsonl"))
        return

    try:
        if ledger:
            payload, exit_code = explain_session(
                ledger_path=ledger[0] if len(ledger) == 1 else ledger,
                session_id=session_id,
                trust_bundle_path=trust_bundle,
                limit=limit,
                allow_archived_prefix=allow_archived_prefix,
            )
        elif pg_dsn_env is not None:
            payload, exit_code = explain_postgres_session(
                pg_dsn_env=pg_dsn_env,
                schema=schema if schema is not None else "kest",
                session_id=session_id,
                trust_bundle_path=trust_bundle,
                agent_id=agent_id,
                limit=limit,
                allow_archived_prefix=allow_archived_prefix,
            )
        else:
            if jsonl is None:
                _abort_usage(
                    DevtoolsUsageError(
                        "Specify exactly one primary source: --ledger, --pg-dsn-env, or --jsonl"
                    )
                )
                return
            payload, exit_code = explain_jsonl_session(
                jsonl_path=jsonl,
                session_id=session_id,
                trust_bundle_path=trust_bundle,
                agent_id=agent_id,
                session_state_jsonl_path=session_state_jsonl,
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


@db_app.command("schema")
def db_schema_cmd(
    backend: Annotated[
        str,
        typer.Option(..., "--backend", help="Target database backend ('postgres' only)."),
    ],
    schema: Annotated[
        str,
        typer.Option("--schema", help="PostgreSQL schema name (lowercase identifier)."),
    ] = "kest",
    partitioned: Annotated[
        bool,
        typer.Option(
            "--partitioned",
            help="Emit declarative PARTITION BY RANGE (created_at_utc) ledger_entries DDL with a DEFAULT partition.",
        ),
    ] = False,
) -> None:
    """Print idempotent SQL DDL for external Kest database provisioning."""
    if backend == "sqlite":
        _abort_usage(
            DevtoolsUsageError(
                "SQLite tables initialize automatically on SqliteCoalescedStore open; use --backend postgres"
            )
        )
        return
    if backend != "postgres":
        _abort_usage(DevtoolsUsageError(f"Unsupported --backend {backend!r}; expected 'postgres'"))
        return
    try:
        validate_pg_schema_name(schema)
    except ValueError as exc:
        _abort_usage(DevtoolsUsageError(str(exc)))
        return
    typer.echo(render_postgres_schema_sql(schema, partitioned=partitioned), nl=False)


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
