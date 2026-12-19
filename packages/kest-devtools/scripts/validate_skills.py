from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MAX_TARGET_BYTES = 12 * 1024
MAX_HARD_BYTES = 24 * 1024
MAX_TARGET_LINES = 300
MAX_HARD_LINES = 500
MAX_DESCRIPTION_CHARS = 1024

_FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)", re.DOTALL)
_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\r\n]*`")
_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str] | None:
    match = _FRONTMATTER_RE.match(text)
    if match is None:
        return None
    raw_yaml = match.group(1)
    body = text[match.end() :]
    parsed: dict[str, str] = {}
    lines = raw_yaml.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            idx += 1
            continue
        if ":" not in line or line.startswith((" ", "\t")):
            idx += 1
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val in (">-", "|", ">", "|-"):
            folded: list[str] = []
            idx += 1
            while idx < len(lines) and (
                lines[idx].startswith(("  ", "\t")) or not lines[idx].strip()
            ):
                if lines[idx].strip():
                    folded.append(lines[idx].strip())
                idx += 1
            parsed[key] = " ".join(folded)
            continue
        if not val:
            # Inspect nested mapping block (e.g. metadata:\n  internal: "true")
            nested: list[str] = []
            idx += 1
            while idx < len(lines) and lines[idx].startswith(("  ", "\t")):
                nested.append(lines[idx].strip())
                idx += 1
            parsed[key] = "\n".join(nested)
            continue
        parsed[key] = val.strip("\"'")
        idx += 1
    return parsed, body


def validate_skills_dir(skills_dir: Path, warnings: list[str] | None = None) -> list[str]:
    errors: list[str] = []
    if not skills_dir.is_dir():
        return [f"Skills directory not found: {skills_dir}"]

    skill_dirs = sorted(
        p for p in skills_dir.iterdir() if p.is_dir() and not p.name.startswith(".")
    )
    if not skill_dirs:
        return [f"No customer skill directories found under {skills_dir}"]

    for skill_dir in skill_dirs:
        if skill_dir.is_symlink():
            errors.append(f"Symlink directory forbidden: {skill_dir}")
            continue

        # No .sh scripts anywhere inside customer skills
        for sh_file in skill_dir.rglob("*.sh"):
            errors.append(f"Forbidden shell script inside customer skill: {sh_file}")

        for item in skill_dir.rglob("*"):
            if item.is_symlink():
                errors.append(f"Forbidden symlink inside customer skill: {item}")

        skill_md = skill_dir / "SKILL.md"
        if not skill_md.is_file():
            errors.append(f"Missing SKILL.md in {skill_dir}")
            continue

        raw_bytes = skill_md.read_bytes()
        text = raw_bytes.decode("utf-8")
        line_count = len(text.splitlines())
        if len(raw_bytes) > MAX_HARD_BYTES:
            errors.append(
                f"{skill_md}: {len(raw_bytes)} bytes exceeds {MAX_HARD_BYTES}-byte hard cap"
            )
        elif len(raw_bytes) >= MAX_TARGET_BYTES and warnings is not None:
            warnings.append(
                f"{skill_md}: {len(raw_bytes)} bytes reaches/exceeds {MAX_TARGET_BYTES}-byte target"
            )
        if line_count > MAX_HARD_LINES:
            errors.append(f"{skill_md}: {line_count} lines exceeds {MAX_HARD_LINES}-line hard cap")
        elif line_count > MAX_TARGET_LINES and warnings is not None:
            warnings.append(
                f"{skill_md}: {line_count} lines exceeds {MAX_TARGET_LINES}-line target"
            )

        parsed_fm = _parse_frontmatter(text)
        if parsed_fm is None:
            errors.append(f"{skill_md}: missing or malformed YAML frontmatter")
            continue
        fm, _body = parsed_fm

        name = fm.get("name", "")
        if name != skill_dir.name:
            errors.append(f"{skill_md}: frontmatter name '{name}' != dir '{skill_dir.name}'")

        desc = fm.get("description", "")
        if not desc:
            errors.append(f"{skill_md}: missing non-empty frontmatter description")
        elif len(desc) > MAX_DESCRIPTION_CHARS:
            errors.append(
                f"{skill_md}: description length {len(desc)} > {MAX_DESCRIPTION_CHARS} chars"
            )

        meta_block = fm.get("metadata", "")
        if ("internal" in meta_block and "true" in meta_block.lower()) or (
            fm.get("internal", "").lower() == "true"
        ):
            errors.append(f"{skill_md}: customer skill must not declare internal=true")

        # Validate relative markdown links across SKILL.md and references/*.md
        md_files = [skill_md]
        refs_dir = skill_dir / "references"
        if refs_dir.is_dir():
            md_files.extend(sorted(refs_dir.glob("*.md")))

        resolved_skill_root = skill_dir.resolve()
        for md_path in md_files:
            md_text = md_path.read_text(encoding="utf-8")
            prose_text = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", md_text))
            for target in _LINK_RE.findall(prose_text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                if target.startswith("/"):
                    errors.append(
                        f"{md_path}: link '{target}' uses absolute path outside skill directory"
                    )
                    continue
                resolved = (md_path.parent / target).resolve()
                try:
                    resolved.relative_to(resolved_skill_root)
                except ValueError:
                    errors.append(f"{md_path}: link '{target}' escapes skill directory {skill_dir}")
                    continue
                if not resolved.exists():
                    errors.append(f"{md_path}: broken relative link '{target}'")

    return errors


def main(argv: list[str] | None = None) -> int:
    default_skills = Path(__file__).resolve().parents[1] / "skills"
    parser = argparse.ArgumentParser(description="Validate shipped Kest v2 customer skills.")
    parser.add_argument(
        "--skills-dir",
        type=Path,
        default=default_skills,
        help="Path to customer skills root directory.",
    )
    args = parser.parse_args(argv)
    warnings: list[str] = []
    errors = validate_skills_dir(args.skills_dir, warnings=warnings)
    for warn in warnings:
        print(f"WARNING: {warn}", file=sys.stderr)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: validated skills in {args.skills_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
