#!/usr/bin/env python3
"""Initialize a clean Git repository for Task 04 (diff-scoped PR modernization).

Creates:
- Commit 1 on `main`: all 3 modules (`legacy_a.rs`, `legacy_b.rs`, `parser.rs`)
  containing baseline legacy code.
- Commit 2 on `feat/parser-update`: focused directive parsing addition in
  `src/parser.rs` only, leaving `legacy_a.rs`, `legacy_b.rs`, and the earlier
  functions in `src/parser.rs` untouched.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def run_git(repo_dir: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed (rc={proc.returncode}): "
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )


def copy_tree(src: Path, dst: Path) -> None:
    for item in src.rglob("*"):
        rel = item.relative_to(src)
        if any(part in (".git", "target", "__pycache__") for part in rel.parts):
            continue
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)


def setup_repo(target_dir: Path) -> None:
    task_dir = Path(__file__).resolve().parent
    base_dir = task_dir / "starter" / "base"
    branch_dir = task_dir / "starter" / "branch"

    if not base_dir.is_dir() or not branch_dir.is_dir():
        raise FileNotFoundError(
            f"Expected starter/base and starter/branch under {task_dir}"
        )

    if target_dir.exists():
        existing = list(target_dir.iterdir())
        if existing:
            raise FileExistsError(
                f"Target directory {target_dir} already exists and is not empty"
            )
    else:
        target_dir.mkdir(parents=True, exist_ok=True)

    run_git(target_dir, "init", "-b", "main")
    run_git(target_dir, "config", "user.name", "Benchmark Setup")
    run_git(target_dir, "config", "user.email", "bench@example.com")
    run_git(target_dir, "config", "commit.gpgsign", "false")

    copy_tree(base_dir, target_dir)
    run_git(target_dir, "add", "-A")
    run_git(target_dir, "commit", "-m", "Initial crate implementation")

    run_git(target_dir, "checkout", "-b", "feat/parser-update")
    copy_tree(branch_dir, target_dir)
    run_git(target_dir, "add", "-A")
    run_git(
        target_dir,
        "commit",
        "-m",
        "feat(parser): add directive header parsing and priority validation",
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Set up the Git repository for 04-diff-scoped-pr-modernization."
    )
    parser.add_argument(
        "target_dir",
        type=Path,
        help="Destination directory for the initialized Git repository.",
    )
    args = parser.parse_args()
    setup_repo(args.target_dir.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
