from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path
from typing import Any

from kest_devtools.keygen import DevtoolsUsageError

HARNESS_SKILL_DIRS: dict[str, Path] = {
    "antigravity": Path(".agents/skills"),
    "claude": Path(".claude/skills"),
    "cursor": Path(".cursor/skills"),
    "codex": Path(".codex/skills"),
}


def resolve_shipped_skills_dir() -> Path:
    repo_skills = Path(__file__).resolve().parents[2] / "skills"
    if repo_skills.is_dir():
        return repo_skills
    bundled_skills = Path(__file__).resolve().parent / "_bundled_skills"
    if bundled_skills.is_dir():
        return bundled_skills
    raise DevtoolsUsageError("Shipped skills directory not found")


def _assert_no_symlinks(path: Path) -> None:
    if path.is_symlink():
        raise DevtoolsUsageError(f"Symlinks are forbidden during skill installation: {path}")
    for root, dirs, files in os.walk(path, followlinks=False):
        root_p = Path(root)
        for d in dirs:
            dp = root_p / d
            if dp.is_symlink():
                raise DevtoolsUsageError(f"Symlink directory forbidden: {dp}")
        for f in files:
            fp = root_p / f
            if fp.is_symlink():
                raise DevtoolsUsageError(f"Symlink file forbidden: {fp}")


def _validate_target_ancestors(dest_root: Path, rel_dest: Path) -> Path:
    dest_resolved = dest_root.resolve()
    cur = dest_root
    for part in rel_dest.parts:
        cur = cur / part
        if cur.is_symlink():
            raise DevtoolsUsageError(f"Symlink forbidden in target path component: {cur}")
        if cur.exists():
            if not cur.is_dir():
                raise DevtoolsUsageError(f"Target path component is not a directory: {cur}")
            try:
                cur.resolve().relative_to(dest_resolved)
            except ValueError as exc:
                raise DevtoolsUsageError(f"Target path escapes destination root: {cur}") from exc
    return cur


def _copy_file_no_follow(src: str, dst: str) -> str:
    return shutil.copy2(src, dst, follow_symlinks=False)


def install_skills(
    *,
    harness: str,
    dest_root: Path,
    force: bool = False,
) -> dict[str, Any]:
    rel_dest = HARNESS_SKILL_DIRS.get(harness)
    if rel_dest is None:
        supported = ", ".join(sorted(HARNESS_SKILL_DIRS))
        raise DevtoolsUsageError(f"Unsupported harness '{harness}'. Expected one of: {supported}")

    if not dest_root.exists() or not dest_root.is_dir() or dest_root.is_symlink():
        raise DevtoolsUsageError(f"Destination directory does not exist or is invalid: {dest_root}")

    src_root = resolve_shipped_skills_dir()
    _assert_no_symlinks(src_root)

    skill_dirs = sorted(p for p in src_root.iterdir() if p.is_dir() and not p.name.startswith("."))
    if not skill_dirs:
        raise DevtoolsUsageError(f"No customer skills found under {src_root}")

    target_root = _validate_target_ancestors(dest_root, rel_dest)
    if target_root.exists():
        _assert_no_symlinks(target_root)

    # Check collisions across every skill folder before mutating anything on disk
    conflicts = [target_root / sd.name for sd in skill_dirs if (target_root / sd.name).exists()]
    if conflicts and not force:
        joined = ", ".join(str(c) for c in conflicts)
        raise DevtoolsUsageError(f"Skills already exist (re-run with --force): {joined}")

    try:
        target_root.mkdir(parents=True, exist_ok=True)
        # Re-verify resolved target hierarchy post-mkdir before writing files
        _validate_target_ancestors(dest_root, rel_dest)

        installed_skills: list[str] = []
        installed_dirs: list[Path] = []
        checksum_lines: list[str] = []

        for sd in skill_dirs:
            dest_skill = target_root / sd.name
            if dest_skill.is_symlink():
                raise DevtoolsUsageError(f"Symlink target forbidden: {dest_skill}")
            if dest_skill.exists():
                shutil.rmtree(dest_skill)
            shutil.copytree(sd, dest_skill, symlinks=False, copy_function=_copy_file_no_follow)
            installed_skills.append(sd.name)
            installed_dirs.append(dest_skill)

        # Hash only the files installed from Kest customer skills (ignore unrelated neighbor folders)
        for dest_skill in installed_dirs:
            for file_path in sorted(p for p in dest_skill.rglob("*") if p.is_file()):
                if file_path.is_symlink():
                    raise DevtoolsUsageError(f"Unexpected symlink in destination: {file_path}")
                digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
                rel_posix = file_path.relative_to(target_root).as_posix()
                checksum_lines.append(f"{digest}  {rel_posix}")

        checksum_path = target_root / "skills-checksums.sha256"
        checksum_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed installing skills into {target_root}: {exc}") from exc

    return {
        "harness": harness,
        "dest_dir": str(target_root),
        "installed_skills": installed_skills,
        "checksum_file": str(checksum_path),
        "files_hashed": len(checksum_lines),
    }
