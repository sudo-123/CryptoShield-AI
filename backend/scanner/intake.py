"""Read-only project intake and safe file enumeration (FR-01, Sec 5.2)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

ALLOWED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".json",
        ".toml",
        ".txt",
        ".conf",
        ".cfg",
        ".yml",
        ".yaml",
        ".ini",
        ".pem",
        ".env",
    }
)

DENIED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "coverage",
        ".next",
    }
)

MAX_FILE_BYTES = 1_048_576  # 1 MiB safety limit per file


@dataclass(frozen=True)
class DiscoveredFile:
    abs_path: Path
    alias: str
    extension: str
    size_bytes: int


@dataclass
class IntakeManifest:
    root_path: Path
    root_alias: str
    files: list[DiscoveredFile]
    skipped: list[dict[str, str]]


def collect_project_files(target_dir: str | Path) -> IntakeManifest:
    """Enumerate authorised project files read-only without executing any target code."""
    root = Path(target_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target project directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {root}")

    files: list[DiscoveredFile] = []
    skipped: list[dict[str, str]] = []

    for item in sorted(root.rglob("*")):
        rel_parts = item.relative_to(root).parts
        if any(part in DENIED_DIRS for part in rel_parts):
            continue
        if not item.is_file():
            continue

        rel_alias = item.relative_to(root).as_posix()
        ext = item.suffix.lower()
        # Handle .env.example or Dockerfile-style names cleanly
        if item.name.endswith(".env.example"):
            ext = ".env"

        if ext not in ALLOWED_EXTENSIONS:
            skipped.append({"file": rel_alias, "reason": f"extension_not_in_allowlist ({ext or 'none'})"})
            continue

        size = item.stat().st_size
        if size > MAX_FILE_BYTES:
            skipped.append({"file": rel_alias, "reason": f"exceeds_size_limit ({size} bytes)"})
            continue

        files.append(
            DiscoveredFile(
                abs_path=item,
                alias=rel_alias,
                extension=ext,
                size_bytes=size,
            )
        )

    return IntakeManifest(
        root_path=root,
        root_alias=root.name,
        files=files,
        skipped=skipped,
    )
