---
name: tdd-verification
description: >-
  Use this skill when implementing features, bug fixes, or Golden Test Vectors
  in Kest v2 to enforce test-first development, anti-assertion-weakening, and
  clean post-edit verification. Don't use for read-only research or pure docs.
metadata:
  internal: "true"
---

# TDD & Verification Gate

## Protocol

1. **Red:** Author a failing unit test or Golden Test Vector reproducing the requirement/bug (`proto run moon -- run <project>:test`) and observe the failure before editing implementation code.
2. **Green:** Implement the minimal, clean fix satisfying the test.
3. **Anti-Weakening Audit:** Never delete, skip, or relax existing assertions to make tests pass. Verify fail-closed error paths explicitly (no empty fallback returns on malformed inputs).
4. **Full Check:** Run `proto run moon -- ci` (or project `test`, `lint`, `format`, and `kest-monorepo:lint-configs`) after your final edit and report exact observed pass/fail counts.
