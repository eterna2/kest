from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import psycopg
from kest_runtime.stores._postgres_schema import (
    POSTGRES_SCHEMA_VERSION,
    render_postgres_schema_sql,
)
from psycopg import sql

DEFAULT_POSTGRES_IMAGE = "postgres:17-alpine"
ALLOWED_POSTGRES_IMAGES: tuple[str, ...] = (
    "postgres:14-alpine",
    "postgres:15-alpine",
    "postgres:16-alpine",
    "postgres:17-alpine",
    "postgres:14",
    "postgres:15",
    "postgres:16",
    "postgres:17",
)


@dataclass(frozen=True)
class PostgresClusterInfo:
    """Connection strings and metadata for the RDS-compatible PostgreSQL instance."""

    source_kind: str  # "external_dsn" or "docker_postgres"
    schema: str
    partitioned: bool
    admin_dsn: str
    runtime_dsn: str
    verifier_dsn: str
    runtime_role: str
    verifier_role: str
    server_version: str
    container_name: str | None = None
    image: str | None = None


def is_docker_available() -> bool:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return False
    probe = subprocess.run(
        [docker_bin, "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return probe.returncode == 0


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _replace_dsn_credentials(dsn: str, *, username: str, password: str) -> str:
    parsed = urlsplit(dsn)
    host = parsed.hostname or "127.0.0.1"
    host_part = f"[{host}]" if ":" in host else host
    port_part = f":{parsed.port}" if parsed.port is not None else ""
    netloc = f"{quote(username, safe='')}:{quote(password, safe='')}@{host_part}{port_part}"
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _wait_for_postgres(admin_dsn: str, *, timeout_seconds: float = 45.0) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=3) as conn:
                conn.execute("SELECT 1")
                return
        except psycopg.Error as exc:
            last_err = exc
            time.sleep(0.5)
    raise RuntimeError(f"PostgreSQL did not become ready within {timeout_seconds}s: {last_err}")


def _bootstrap_schema_and_roles(
    admin_dsn: str,
    *,
    source_kind: str,
    schema: str,
    partitioned: bool,
    runtime_role: str,
    verifier_role: str,
    container_name: str | None = None,
    image: str | None = None,
) -> PostgresClusterInfo:
    runtime_pw = secrets.token_urlsafe(24)
    verifier_pw = secrets.token_urlsafe(24)
    ddl = render_postgres_schema_sql(schema, partitioned=partitioned)

    with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=10) as conn:
        ver_row = conn.execute("SHOW server_version").fetchone()
        server_version = str(ver_row[0]) if ver_row else "unknown"
        conn.execute(ddl)
        for role_name, role_pw in ((runtime_role, runtime_pw), (verifier_role, verifier_pw)):
            exists = conn.execute(
                "SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,)
            ).fetchone()
            if exists is None:
                conn.execute(
                    sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        sql.Identifier(role_name), sql.Literal(role_pw)
                    )
                )
            else:
                conn.execute(
                    sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                        sql.Identifier(role_name), sql.Literal(role_pw)
                    )
                )

        # Apply the 3-role least-privilege grants matching _postgres_schema.py comments.
        sch = sql.Identifier(schema)
        rt_id = sql.Identifier(runtime_role)
        vf_id = sql.Identifier(verifier_role)
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(sch, rt_id))
        conn.execute(sql.SQL("GRANT SELECT ON {}.kest_schema_version TO {}").format(sch, rt_id))
        for tbl in (
            "session_state",
            "unpersisted_handoff_heads",
            "consumed_jtis",
            "epoch_watermarks",
            "pruned_watermarks",
            "inflight_intents",
            "session_tombstones",
        ):
            conn.execute(
                sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON {}.{} TO {}").format(
                    sch, sql.Identifier(tbl), rt_id
                )
            )
        conn.execute(sql.SQL("GRANT SELECT, INSERT ON {}.ledger_entries TO {}").format(sch, rt_id))
        conn.execute(
            sql.SQL("REVOKE UPDATE, DELETE, TRUNCATE ON {}.ledger_entries FROM {}").format(
                sch, rt_id
            )
        )
        conn.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(sch, vf_id))
        conn.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}").format(sch, vf_id))

    runtime_dsn = _replace_dsn_credentials(admin_dsn, username=runtime_role, password=runtime_pw)
    verifier_dsn = _replace_dsn_credentials(admin_dsn, username=verifier_role, password=verifier_pw)
    return PostgresClusterInfo(
        source_kind=source_kind,
        schema=schema,
        partitioned=partitioned,
        admin_dsn=admin_dsn,
        runtime_dsn=runtime_dsn,
        verifier_dsn=verifier_dsn,
        runtime_role=runtime_role,
        verifier_role=verifier_role,
        server_version=server_version,
        container_name=container_name,
        image=image,
    )


def _cleanup_schema_and_roles(info: PostgresClusterInfo) -> None:
    if info.source_kind != "external_dsn":
        return
    with psycopg.connect(info.admin_dsn, autocommit=True, connect_timeout=10) as conn:
        conn.execute(
            sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(info.schema))
        )
        for role_name in (info.runtime_role, info.verifier_role):
            conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role_name)))


@contextmanager
def open_postgres_cluster(
    *,
    partitioned: bool = True,
    image: str | None = None,
) -> Iterator[PostgresClusterInfo]:
    """Yield an isolated RDS-compatible PostgreSQL schema with 3-role RBAC.

    Uses ``KEST_E2E_PG_ADMIN_DSN`` when set (e.g. ``docker compose up -d postgres``
    or CI ``postgres-compat-matrix``); otherwise launches an ephemeral
    ``postgres:17-alpine`` Docker container bound to loopback with ``--rm``.
    """
    suffix = uuid.uuid4().hex[:10]
    schema = f"kest_e2e_{suffix}"
    runtime_role = f"kest_rt_{suffix}"
    verifier_role = f"kest_vf_{suffix}"

    external_admin = os.environ.get("KEST_E2E_PG_ADMIN_DSN", "").strip()
    if external_admin:
        info = _bootstrap_schema_and_roles(
            external_admin,
            source_kind="external_dsn",
            schema=schema,
            partitioned=partitioned,
            runtime_role=runtime_role,
            verifier_role=verifier_role,
        )
        try:
            yield info
        finally:
            _cleanup_schema_and_roles(info)
        return

    docker_bin = shutil.which("docker")
    if docker_bin is None or not is_docker_available():
        raise RuntimeError("No KEST_E2E_PG_ADMIN_DSN set and Docker daemon is unavailable.")

    requested_image = image or os.environ.get("KEST_E2E_PG_IMAGE", DEFAULT_POSTGRES_IMAGE)
    # Assign a constant literal per branch so no input taint flows into docker argv.
    if requested_image == "postgres:14-alpine":
        pg_image = "postgres:14-alpine"
    elif requested_image == "postgres:15-alpine":
        pg_image = "postgres:15-alpine"
    elif requested_image == "postgres:16-alpine":
        pg_image = "postgres:16-alpine"
    elif requested_image == "postgres:17-alpine":
        pg_image = "postgres:17-alpine"
    elif requested_image == "postgres:14":
        pg_image = "postgres:14"
    elif requested_image == "postgres:15":
        pg_image = "postgres:15"
    elif requested_image == "postgres:16":
        pg_image = "postgres:16"
    elif requested_image == "postgres:17":
        pg_image = "postgres:17"
    else:
        raise ValueError(
            f"Unsupported PostgreSQL Docker image reference: {requested_image!r}. "
            f"Allowed: {sorted(ALLOWED_POSTGRES_IMAGES)}"
        )
    container_name = f"kest-pg-e2e-{suffix}"
    admin_pw = secrets.token_urlsafe(24)
    port = _pick_free_port()

    # Pass POSTGRES_PASSWORD via process env (-e POSTGRES_PASSWORD) rather than argv.
    child_env = os.environ.copy()
    child_env["POSTGRES_PASSWORD"] = admin_pw
    cmd = [
        docker_bin,
        "run",
        "--rm",
        "-d",
        "--name",
        container_name,
        "-e",
        "POSTGRES_USER=kest_admin",
        "-e",
        "POSTGRES_PASSWORD",
        "-e",
        "POSTGRES_DB=kest_e2e",
        "-p",
        f"127.0.0.1:{port}:5432",
        pg_image,
    ]
    # pg_image is resolved strictly to a constant literal; shell=False.
    run_res = subprocess.run(cmd, capture_output=True, text=True, env=child_env, check=False)
    if run_res.returncode != 0:
        raise RuntimeError(f"docker run {pg_image} failed: {run_res.stderr}\n{run_res.stdout}")

    try:
        admin_dsn = f"postgresql://kest_admin:{quote(admin_pw, safe='')}@127.0.0.1:{port}/kest_e2e"
        _wait_for_postgres(admin_dsn)
        with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=10) as conn:
            conn.execute("ALTER DATABASE kest_e2e SET idle_in_transaction_session_timeout = '10s'")
        info = _bootstrap_schema_and_roles(
            admin_dsn,
            source_kind="docker_postgres",
            schema=schema,
            partitioned=partitioned,
            runtime_role=runtime_role,
            verifier_role=verifier_role,
            container_name=container_name,
            image=pg_image,
        )
        yield info
    finally:
        subprocess.run(
            [docker_bin, "stop", "-t", "5", container_name],
            capture_output=True,
            text=True,
            check=False,
        )


def verify_rds_records(
    info: PostgresClusterInfo,
    *,
    expected_sessions: dict[str, str],
    expected_denial_codes: set[str],
    expected_agents: set[str],
    absent_agents: set[str] | None = None,
    expected_approval_jti: str,
    canary_secret: str,
    api_key_secret: str | None,
) -> dict[str, Any]:
    """Query Postgres directly as verifier role and prove append-only enforcement."""
    sch = sql.Identifier(info.schema)
    with psycopg.connect(info.verifier_dsn, connect_timeout=10) as conn:
        schema_ver_row = conn.execute(
            sql.SQL(
                "SELECT schema_version FROM {}.kest_schema_version WHERE singleton_id = 1"
            ).format(sch)
        ).fetchone()
        assert schema_ver_row is not None
        assert int(schema_ver_row[0]) == POSTGRES_SCHEMA_VERSION

        session_rows = conn.execute(
            sql.SQL(
                "SELECT agent_id, session_id, next_seq, is_locked, coi_locks_json, "
                "scope_taints_json FROM {}.session_state ORDER BY agent_id, session_id"
            ).format(sch)
        ).fetchall()
        session_map: dict[tuple[str, str], dict[str, Any]] = {}
        for aid, sid, next_seq, is_locked, coi_json, taints_json in session_rows:
            session_map[(str(aid), str(sid))] = {
                "next_seq": int(next_seq),
                "is_locked": bool(is_locked),
                "coi_locks": dict(json.loads(str(coi_json))),
                "scope_taints": dict(json.loads(str(taints_json))),
            }

        for sid, aid in expected_sessions.items():
            assert (aid, sid) in session_map, (
                f"Missing session_state row for ({aid}, {sid}); got {sorted(session_map)}"
            )

        ledger_rows = conn.execute(
            sql.SQL(
                "SELECT agent_id, session_id, seq, event_kind, denial_code, jws_compact "
                "FROM {}.ledger_entries ORDER BY agent_id, session_id, seq"
            ).format(sch)
        ).fetchall()
        assert ledger_rows, "Expected non-empty ledger_entries table"

        seen_agents: set[str] = set()
        seen_denials: set[str] = set()
        seqs_by_partition: dict[tuple[str, str], list[int]] = {}
        for aid, sid, seq, _kind, denial_code, jws in ledger_rows:
            aid_s = str(aid)
            sid_s = str(sid)
            jws_s = str(jws)
            seen_agents.add(aid_s)
            if denial_code is not None:
                seen_denials.add(str(denial_code))
            seqs_by_partition.setdefault((aid_s, sid_s), []).append(int(seq))
            assert canary_secret not in jws_s, "Canary secret leaked into ledger_entries!"
            if api_key_secret:
                assert api_key_secret not in jws_s, "API key leaked into ledger_entries!"

        for key, seqs in seqs_by_partition.items():
            assert seqs == list(range(len(seqs))), f"Non-contiguous seq in {key}: {seqs}"

        assert expected_agents.issubset(seen_agents), (
            f"Missing agents in ledger_entries: expected {expected_agents}, got {seen_agents}"
        )
        if absent_agents:
            unexpected_in_ledger = absent_agents & seen_agents
            assert not unexpected_in_ledger, (
                f"Stateless verifier agents must have zero ledger_entries rows: {unexpected_in_ledger}"
            )
            session_agents = {aid for aid, _sid in session_map}
            unexpected_in_state = absent_agents & session_agents
            assert not unexpected_in_state, (
                f"Stateless verifier agents must have zero session_state rows: {unexpected_in_state}"
            )
        assert expected_denial_codes.issubset(seen_denials), (
            f"Missing denials in ledger_entries: expected {expected_denial_codes}, got {seen_denials}"
        )

        jti_rows = conn.execute(
            sql.SQL("SELECT agent_id, kind, jti, session_id FROM {}.consumed_jtis").format(sch)
        ).fetchall()
        consumed_approval_jtis = {str(r[2]) for r in jti_rows if str(r[1]) == "approval"}
        consumed_pop_jtis = {str(r[2]) for r in jti_rows if str(r[1]) == "pop"}
        assert expected_approval_jti in consumed_approval_jtis, (
            f"Expected approval jti {expected_approval_jti!r} in consumed_jtis; "
            f"got {consumed_approval_jtis}"
        )
        assert consumed_pop_jtis, "Expected at least one consumed PoP jti in consumed_jtis"

        wm_rows = conn.execute(
            sql.SQL(
                "SELECT agent_id, max_bundle_epoch, max_revocation_epoch FROM {}.epoch_watermarks"
            ).format(sch)
        ).fetchall()
        assert wm_rows, "Expected epoch_watermarks rows"
        if absent_agents:
            jti_agents = {str(r[0]) for r in jti_rows}
            wm_agents = {str(r[0]) for r in wm_rows}
            assert not (absent_agents & jti_agents), (
                f"Stateless agents must have zero consumed_jtis rows: {absent_agents & jti_agents}"
            )
            assert not (absent_agents & wm_agents), (
                f"Stateless agents must have zero epoch_watermarks rows: {absent_agents & wm_agents}"
            )

    # Prove append-only defense-in-depth on BOTH runtime role (REVOKE) and admin role (trigger).
    sample_sid = next(iter(expected_sessions.keys()))
    for label, dsn, expected_markers in (
        ("runtime_role", info.runtime_dsn, ("permission denied", "append-only")),
        ("admin_trigger", info.admin_dsn, ("append-only",)),
    ):
        for stmt_sql in (
            sql.SQL("UPDATE {}.ledger_entries SET event_kind = 'TAMPERED' WHERE session_id = %s"),
            sql.SQL("DELETE FROM {}.ledger_entries WHERE session_id = %s"),
            sql.SQL("TRUNCATE TABLE {}.ledger_entries"),
        ):
            with psycopg.connect(dsn, autocommit=False, connect_timeout=10) as conn:
                blocked = False
                try:
                    if "%s" in stmt_sql.as_string(conn):
                        conn.execute(stmt_sql.format(sch), (sample_sid,))
                    else:
                        conn.execute(stmt_sql.format(sch))
                except psycopg.Error as exc:
                    msg = str(exc).lower()
                    blocked = any(m in msg for m in expected_markers)
                    assert blocked, f"{label} unexpected error: {exc}"
                finally:
                    conn.rollback()
                assert blocked, f"{label} unexpectedly allowed append-only mutation!"

    return {
        "schema_version": int(schema_ver_row[0]),
        "session_state_count": len(session_rows),
        "ledger_entry_count": len(ledger_rows),
        "agents_seen": sorted(seen_agents),
        "denial_codes_seen": sorted(seen_denials),
        "consumed_approval_jtis": sorted(consumed_approval_jtis),
        "consumed_pop_jti_count": len(consumed_pop_jtis),
        "epoch_watermark_rows": len(wm_rows),
        "append_only_verified": True,
        "sessions": {f"{aid}:{sid}": data for (aid, sid), data in sorted(session_map.items())},
    }
