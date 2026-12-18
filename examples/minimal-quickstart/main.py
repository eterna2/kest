from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from kest_devtools.keygen import (
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    WORKLOAD_DEV_KID,
    run_dev_keygen,
)
from kest_devtools.verify import verify_ledger_files
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)


async def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    tpl_dir = (
        repo_root
        / "packages"
        / "kest-devtools"
        / "src"
        / "kest_devtools"
        / "templates"
        / "devsecops"
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        keys_dir = tmp_path / "keys"
        keygen = run_dev_keygen(out_dir=keys_dir, bundle_id="minimal-quickstart", sign_dir=tpl_dir)
        now = [min(int(keygen["not_after"]) - 10_000, 1_800_000_000)]

        db_path = tmp_path / "kest.db"
        store = SqliteCoalescedStore(db_path, synchronous="FULL")
        await store.initialize()

        try:
            runtime = KestRuntime.from_bundle(
                (keys_dir / "trust_bundle.json").read_text(encoding="utf-8"),
                (keys_dir / "manifest.jws").read_text(encoding="utf-8"),
                (keys_dir / "policy.jws").read_text(encoding="utf-8"),
                agent_id="secops-triage",
                workload_signer=SignerConfig(
                    kid=WORKLOAD_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=(keys_dir / "workload_priv.pem").read_text(encoding="utf-8"),
                ),
                ledger_signer=SignerConfig(
                    kid=LEDGER_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=(keys_dir / "ledger_verifier_priv.pem").read_text(
                        encoding="utf-8"
                    ),
                    issuer_id=LEDGER_DEV_ISSUER_ID,
                ),
                coordinator=CoalescedCommitCoordinator(store),
                clock=lambda: now[0],
            )
            session = runtime.new_session("sess-minimal-001")

            # 1. Permitted tool execution commits signed response receipt
            async with runtime.guard(session, "read_logs", {"service": "auth"}) as permit:
                await permit.inspect_response(b'{"errors": 0}')

            # 2. Unclassified tool fails closed with capability-safe LLM string
            now[0] += 1
            denied: KestDeniedError | None = None
            try:
                async with runtime.guard(session, "unknown_shell", {"cmd": "id"}):
                    raise AssertionError("unclassified tool must not execute")
            except KestDeniedError as exc:
                denied = exc
                assert exc.code == DenialCode.TOOL_UNCLASSIFIED
                assert exc.llm_message == "CAPABILITY_UNAVAILABLE"
            assert denied is not None
        finally:
            await store.close()

        # 3. Verify cryptographic ledger hash chain offline
        report, exit_code = verify_ledger_files(
            ledger_path=db_path,
            trust_bundle_path=keys_dir / "trust_bundle.json",
        )
        assert exit_code == 0
        assert report["merkle_verified"] is True

    print("Minimal quickstart example passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
