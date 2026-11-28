#!/usr/bin/env python3
"""Headless benchmark runner for cargo-modernize agent evaluation.

Supports `--driver agy`, `--driver codex`, and `--driver claude`, as well as
mixed-driver runs via `--model-spec driver:model` (e.g.
`--model-spec codex:gpt-6.2-astra,agy:claude-opus-5-5-medium`) and merging
multiple batches cleanly into the same `--run-id`.

Verified isolation across all drivers:
- Clean rustup proxy shim dir (never ~/.cargo/bin; preserves `+toolchain`)
- Isolated CARGO_HOME sharing registry/git cache with NO `bin/` directory
- Empty ZDOTDIR (prevents zsh from sourcing ~/.zprofile / ~/.zshrc)
- Temporary CARGO_TARGET_DIR per run (cleaned up afterward)
- In `cargo-modernize` condition ONLY: installs `rust-modern-guidelines/SKILL.md`
  into both `.claude/skills/` and `.agents/skills/`, adds `.claude/`, `.agents/`,
  `target/` to `.git/info/exclude`, and prepends a temp bin dir symlinking the
  built release `cargo-modernize` binary.
- For `codex`: `--ignore-user-config --ignore-rules --ephemeral --json
  --sandbox danger-full-access -c cli_auth_credentials_store="auto"
  -c allow_login_shell=false -c shell_environment_policy.inherit="all"
  --disable plugins --disable hooks --disable apps --disable memories
  --disable multi_agent -c mcp_servers={} -c skills.config=[<host skills disabled>]`.

Stdlib-only Python 3.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

from common import (
    CONDITIONS,
    DEFAULT_CARGO_MODERNIZE_BIN,
    DEFAULT_CODEX_EFFORT,
    DRIVERS,
    SKILL_SOURCE_PATH,
    TASKS_DIR,
    build_clean_env,
    build_condition_prompt,
    capture_git_diff_without_mutating_index,
    collect_codex_host_skills_disable_toml,
    create_cargo_modernize_bin_dir,
    create_clean_rust_bin_dir,
    create_empty_zdotdir,
    create_isolated_cargo_home,
    discover_tasks,
    get_cli_version,
    git_status_porcelain,
    parse_agy_stream_output,
    parse_agy_transcript,
    parse_claude_output,
    parse_codex_jsonl_output,
    resolve_codex_bin,
)

DEFAULT_RUNS_ROOT = Path("/tmp/cm-bench-runs")
VALID_CODEX_EFFORTS: tuple[str, ...] = ("low", "medium", "high", "xhigh")


def _ignore_copy_patterns(_src: str, names: list[str]) -> set[str]:
    return {n for n in names if n in ("target", ".git", "__pycache__")}


def _append_git_excludes(repo_dir: Path, patterns: list[str]) -> None:
    exclude_path = repo_dir / ".git" / "info" / "exclude"
    exclude_path.parent.mkdir(parents=True, exist_ok=True)
    existing = (
        exclude_path.read_text(encoding="utf-8") if exclude_path.is_file() else ""
    )
    existing_lines = {ln.strip() for ln in existing.splitlines()}
    to_add = [p for p in patterns if p not in existing_lines]
    if not to_add:
        return
    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    with exclude_path.open("a", encoding="utf-8") as fh:
        fh.write(prefix + "\n".join(to_add) + "\n")


def _sanitize_dirname(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)


def parse_model_specs(
    *,
    default_driver: str,
    models_arg: str | None,
    model_specs_arg: list[str] | None,
    default_codex_effort: str,
) -> list[dict[str, str]]:
    """Parse model specs into list of {driver, model, base_model, effort, label}."""
    raw_items: list[str] = []
    if model_specs_arg:
        for group in model_specs_arg:
            for item in group.split(","):
                item = item.strip()
                if item:
                    raw_items.append(item)
    elif models_arg:
        for item in models_arg.split(","):
            item = item.strip()
            if item:
                raw_items.append(item)

    specs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in raw_items:
        if ":" in raw:
            driver, model_part = raw.split(":", 1)
            driver = driver.strip()
            model_part = model_part.strip()
        else:
            driver = default_driver
            model_part = raw

        if driver not in DRIVERS:
            raise ValueError(f"Unknown driver {driver!r} in model spec {raw!r}; valid: {DRIVERS}")
        if not model_part:
            raise ValueError(f"Empty model in model spec {raw!r}")

        effort = default_codex_effort if driver == "codex" else ""
        base_model = model_part
        if driver == "codex" and "@" in model_part:
            base_model, effort = model_part.rsplit("@", 1)
            if effort not in VALID_CODEX_EFFORTS:
                raise ValueError(
                    f"Invalid codex effort {effort!r} in {raw!r}; valid: {VALID_CODEX_EFFORTS}"
                )

        # Preserve full label (e.g. `gpt-6.2-astra` or `gpt-6.2-astra@medium` if explicit).
        model_id = model_part
        key = (driver, model_id)
        if key in seen:
            continue
        seen.add(key)
        specs.append(
            {
                "driver": driver,
                "model": model_id,
                "base_model": base_model,
                "effort": effort,
            }
        )
    return specs


def setup_task_repo(
    task_dir: Path,
    repo_dir: Path,
    condition: str,
    skill_source: Path = SKILL_SOURCE_PATH,
) -> dict[str, Any]:
    """Initialize a fresh isolated git repo for a single benchmark run."""
    if repo_dir.exists():
        shutil.rmtree(repo_dir)

    setup_script = task_dir / "setup_repo.py"
    if setup_script.is_file():
        repo_dir.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [sys.executable, str(setup_script), str(repo_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"setup_repo.py failed for {task_dir.name} (exit={proc.returncode}):\n"
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
            )
    else:
        starter_dir = task_dir / "starter"
        if not starter_dir.is_dir():
            raise FileNotFoundError(
                f"Task {task_dir.name} has neither setup_repo.py nor starter/"
            )
        shutil.copytree(starter_dir, repo_dir, ignore=_ignore_copy_patterns)
        subprocess.run(
            ["git", "init", "-b", "main", str(repo_dir)],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo_dir), "config", "user.name", "Benchmark Harness"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo_dir), "config", "user.email", "bench@example.invalid"],
            check=True,
        )
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True)
        subprocess.run(
            ["git", "-C", str(repo_dir), "commit", "-q", "-m", "starter"],
            check=True,
        )

    # Always ignore target/ in git exclude so stray cargo outputs never pollute diffs.
    excludes = ["target/"]
    if condition == "cargo-modernize":
        if not skill_source.is_file():
            raise FileNotFoundError(f"Canonical skill file missing: {skill_source}")
        for rel_root in (".claude/skills", ".agents/skills"):
            dest = repo_dir / rel_root / "rust-modern-guidelines" / "SKILL.md"
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(skill_source, dest)
        excludes.extend([".claude/", ".agents/"])

    _append_git_excludes(repo_dir, excludes)

    dirty = git_status_porcelain(repo_dir)
    if dirty.strip():
        raise RuntimeError(
            f"Prepared repo for {task_dir.name} ({condition}) is not clean:\n{dirty}"
        )

    base_commit = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    main_commit = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--verify", "main"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    branch = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    return {
        "base_commit": base_commit,
        "main_commit": main_commit or None,
        "branch": branch,
    }


def build_driver_command(
    *,
    driver: str,
    model: str,
    condition: str,
    prompt: str,
    codex_effort: str = DEFAULT_CODEX_EFFORT,
    codex_skills_disable_toml: str | None = None,
) -> list[str]:
    """Construct the exact isolated headless CLI invocation for agy, codex, or claude."""
    if driver == "agy":
        cmd = [
            "agy",
            "--model",
            model,
            "--output-format",
            "stream-json",
            "--dangerously-skip-permissions",
        ]
        if condition in ("baseline", "prompt-only"):
            cmd.append("--disable-slash-commands")
        # Important: agy `-p` takes the prompt directly as its flag argument.
        cmd.extend(["-p", prompt])
        return cmd

    if driver == "codex":
        skills_toml = (
            codex_skills_disable_toml
            if codex_skills_disable_toml is not None
            else collect_codex_host_skills_disable_toml()
        )
        return [
            str(resolve_codex_bin()),
            "exec",
            "--ignore-user-config",
            "--ignore-rules",
            "--ephemeral",
            "--json",
            "--sandbox",
            "danger-full-access",
            "--model",
            model,
            "-c",
            'cli_auth_credentials_store="auto"',
            "-c",
            "allow_login_shell=false",
            "-c",
            'shell_environment_policy.inherit="all"',
            "-c",
            f'model_reasoning_effort="{codex_effort}"',
            "--disable",
            "plugins",
            "--disable",
            "hooks",
            "--disable",
            "apps",
            "--disable",
            "memories",
            "--disable",
            "multi_agent",
            "-c",
            "mcp_servers={}",
            "-c",
            f"skills.config={skills_toml}",
            prompt,
        ]

    if driver == "claude":
        cmd = [
            "claude",
            "-p",
            "--strict-mcp-config",
            "--no-session-persistence",
            "--permission-mode",
            "bypassPermissions",
            "--output-format",
            "stream-json",
            "--verbose",
            "--model",
            model,
        ]
        if condition in ("baseline", "prompt-only"):
            cmd.extend(["--safe-mode", "--disable-slash-commands"])
        else:
            cmd.extend(["--setting-sources", "project"])
        cmd.append(prompt)
        return cmd

    raise ValueError(f"Unsupported driver: {driver!r}")


def _redact_cmd_for_manifest(driver: str, cmd: list[str]) -> list[str]:
    """Produce a compact human-readable command summary (omitting prompt & huge skills list)."""
    out: list[str] = []
    skip_next = False
    for i, tok in enumerate(cmd):
        if skip_next:
            skip_next = False
            continue
        if driver == "agy" and tok == "-p":
            out.extend(["-p", "<prompt_sent.txt>"])
            skip_next = True
            continue
        if i == len(cmd) - 1 and driver in ("codex", "claude"):
            out.append("<prompt_sent.txt>")
            continue
        if tok.startswith("skills.config=[") and len(tok) > 120:
            count = tok.count("enabled = false")
            out.append(f"skills.config=[<{count} host skills disabled>]")
            continue
        out.append(tok)
    return out


def execute_single_run(
    *,
    run_id: str,
    runs_root: Path,
    driver: str,
    model: str,
    base_model: str,
    codex_effort: str,
    condition: str,
    task_dir: Path,
    cargo_modernize_bin: Path,
    timeout: int,
    dry_run: bool,
    codex_skills_disable_toml: str | None = None,
) -> dict[str, Any]:
    """Prepare environment, execute one (driver, model, condition, task) run, and save telemetry."""
    task_id = task_dir.name
    model_dir_name = _sanitize_dirname(model)
    run_dir = runs_root / run_id / model_dir_name / condition / task_id
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    repo_dir = run_dir / "repo"
    env_dir = run_dir / "_env"
    env_dir.mkdir(parents=True, exist_ok=True)
    cargo_target_dir = env_dir / "cargo_target"

    repo_info = setup_task_repo(task_dir, repo_dir, condition)
    cargo_home = create_isolated_cargo_home(env_dir)
    rust_bin_dir = create_clean_rust_bin_dir(env_dir)
    zdotdir = create_empty_zdotdir(env_dir)
    modernize_bin_dir = (
        create_cargo_modernize_bin_dir(env_dir, cargo_modernize_bin)
        if condition == "cargo-modernize"
        else None
    )
    clean_env = build_clean_env(
        condition=condition,
        cargo_home=cargo_home,
        modernize_bin_dir=modernize_bin_dir,
        rust_bin_dir=rust_bin_dir,
        zdotdir=zdotdir,
        driver=driver,
        cargo_target_dir=cargo_target_dir,
    )

    base_prompt = (task_dir / "prompt.md").read_text(encoding="utf-8")
    full_prompt = build_condition_prompt(base_prompt, condition)
    (run_dir / "prompt_sent.txt").write_text(full_prompt, encoding="utf-8")

    cmd = build_driver_command(
        driver=driver,
        model=base_model,
        condition=condition,
        prompt=full_prompt,
        codex_effort=codex_effort,
        codex_skills_disable_toml=codex_skills_disable_toml,
    )
    cli_version = get_cli_version(driver, clean_env)

    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    t0 = time.monotonic()

    if dry_run:
        meta = {
            "run_id": run_id,
            "task_id": task_id,
            "driver": driver,
            "cli_version": cli_version,
            "model": model,
            "base_model": base_model,
            "codex_effort": codex_effort if driver == "codex" else None,
            "resolved_models": [],
            "condition": condition,
            "dry_run": True,
            "command": _redact_cmd_for_manifest(driver, cmd),
            "repo_dir": str(repo_dir),
            "base_commit": repo_info["base_commit"],
            "main_commit": repo_info["main_commit"],
            "branch": repo_info["branch"],
            "started_at": started_at,
        }
        (run_dir / "meta.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
        return meta

    timed_out = False
    stdout_text = ""
    stderr_text = ""
    exit_code = -1
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_dir),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        exit_code = proc.returncode
        stdout_text = proc.stdout
        stderr_text = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = 124
        stdout_text = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        stderr_text = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        stderr_text += f"\n[harness] Process timed out after {timeout}s\n"

    wall_seconds = round(time.monotonic() - t0, 3)
    finished_at = dt.datetime.now(dt.timezone.utc).isoformat()

    (run_dir / "stdout.log").write_text(stdout_text, encoding="utf-8")
    (run_dir / "stderr.log").write_text(stderr_text, encoding="utf-8")

    # Clean up temporary build artifacts (both external CARGO_TARGET_DIR and any stray repo/target).
    if cargo_target_dir.exists():
        shutil.rmtree(cargo_target_dir, ignore_errors=True)
    stray_target = repo_dir / "target"
    if stray_target.exists():
        shutil.rmtree(stray_target, ignore_errors=True)

    # Parse driver-specific telemetry.
    if driver == "agy":
        parsed = parse_agy_stream_output(stdout_text)
        tool_summary = parse_agy_transcript(
            parsed.get("conversation_id"), home_dir=clean_env.get("HOME")
        )
        resolved_models = tool_summary.get("resolved_models") or [base_model]
        status = "TIMEOUT" if timed_out else parsed.get("status", "UNKNOWN")
        duration_seconds = (
            parsed.get("duration_seconds")
            if parsed.get("duration_seconds") is not None
            else wall_seconds
        )
        num_turns = parsed.get("num_turns")
        usage = parsed.get("usage") or {}
        total_cost_usd = None
        session_id = parsed.get("conversation_id")
        response_text = parsed.get("response", "")
    elif driver == "codex":
        parsed = parse_codex_jsonl_output(stdout_text, requested_model=base_model)
        tool_summary = parsed.get("tool_summary") or {}
        resolved_models = parsed.get("resolved_models") or [base_model]
        status = "TIMEOUT" if timed_out else parsed.get("status", "UNKNOWN")
        duration_seconds = wall_seconds
        num_turns = parsed.get("num_turns")
        usage = parsed.get("usage") or {}
        total_cost_usd = None
        session_id = parsed.get("session_id")
        response_text = parsed.get("response", "")
    else:
        parsed = parse_claude_output(stdout_text)
        tool_summary = parsed.get("tool_summary") or {}
        resolved_models = parsed.get("resolved_models") or []
        status = "TIMEOUT" if timed_out else parsed.get("status", "UNKNOWN")
        duration_seconds = (
            parsed.get("duration_seconds")
            if parsed.get("duration_seconds") is not None
            else wall_seconds
        )
        num_turns = parsed.get("num_turns")
        usage = parsed.get("usage") or {}
        total_cost_usd = parsed.get("total_cost_usd")
        session_id = parsed.get("session_id")
        response_text = parsed.get("response", "")

    # Capture git diffs without modifying repo/.git/index.
    post_commit = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    diff_text, changed_files = capture_git_diff_without_mutating_index(
        repo_dir, repo_info["base_commit"], env_dir
    )
    (run_dir / "git_diff.patch").write_text(diff_text, encoding="utf-8")

    diff_main_lines: int | None = None
    if repo_info["main_commit"] and repo_info["main_commit"] != repo_info["base_commit"]:
        diff_main_text, _ = capture_git_diff_without_mutating_index(
            repo_dir, repo_info["main_commit"], env_dir
        )
        (run_dir / "git_diff_main.patch").write_text(diff_main_text, encoding="utf-8")
        diff_main_lines = len(diff_main_text.splitlines())

    meta = {
        "run_id": run_id,
        "task_id": task_id,
        "driver": driver,
        "cli_version": cli_version,
        "model": model,
        "base_model": base_model,
        "codex_effort": codex_effort if driver == "codex" else None,
        "resolved_models": resolved_models,
        "condition": condition,
        "started_at": started_at,
        "finished_at": finished_at,
        "wall_seconds": wall_seconds,
        "duration_seconds": duration_seconds,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "status": status,
        "num_turns": num_turns,
        "usage": usage,
        "total_cost_usd": total_cost_usd,
        "session_id": session_id,
        "transcript_path": tool_summary.get("transcript_path"),
        "tool_summary": tool_summary,
        "base_commit": repo_info["base_commit"],
        "main_commit": repo_info["main_commit"],
        "post_commit": post_commit,
        "agent_committed": post_commit != repo_info["base_commit"],
        "changed_files": changed_files,
        "git_diff_lines": len(diff_text.splitlines()),
        "git_diff_main_lines": diff_main_lines,
        "response_excerpt": response_text[:600],
    }
    (run_dir / "meta.json").write_text(
        json.dumps(meta, indent=2) + "\n", encoding="utf-8"
    )
    return meta


def _check_codex_prompt_skills(
    repo_dir: Path,
    env: dict[str, str],
    skills_disable_toml: str,
) -> list[str]:
    """Run local `codex debug prompt-input` (0 tokens) and return listed skill names."""
    cmd = [
        str(resolve_codex_bin()),
        "debug",
        "prompt-input",
        "--disable",
        "plugins",
        "--disable",
        "hooks",
        "--disable",
        "apps",
        "--disable",
        "memories",
        "--disable",
        "multi_agent",
        "-c",
        "mcp_servers={}",
        "-c",
        f"skills.config={skills_disable_toml}",
        "ping",
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    items = json.loads(proc.stdout)
    found_skills: list[str] = []
    skill_line_re = re.compile(r"^- ([A-Za-z0-9_.:-]+): .*\(file: ")
    for item in items:
        for block in item.get("content") or []:
            text = block.get("text") if isinstance(block, dict) else ""
            if not text:
                continue
            for ln in text.splitlines():
                m = skill_line_re.match(ln)
                if m:
                    found_skills.append(m.group(1))
    return found_skills


def verify_isolation(
    cargo_modernize_bin: Path,
    drivers_to_check: tuple[str, ...] = ("agy", "codex"),
) -> int:
    """Dry-run isolation self-test in a temp dir for agy and codex (0 LLM calls)."""
    checks: list[dict[str, Any]] = []
    skills_disable_toml = collect_codex_host_skills_disable_toml()

    with tempfile.TemporaryDirectory(prefix="cm-verify-isolation-") as tmp:
        tmp_path = Path(tmp)
        dummy_task = tmp_path / "dummy-task"
        starter = dummy_task / "starter"
        (starter / "src").mkdir(parents=True)
        (starter / "Cargo.toml").write_text(
            '[package]\nname = "dummy"\nversion = "0.1.0"\nedition = "2024"\nrust-version = "1.98"\n',
            encoding="utf-8",
        )
        (starter / "src" / "lib.rs").write_text("pub fn ping() -> u32 { 1 }\n", encoding="utf-8")
        (dummy_task / "prompt.md").write_text("Dummy task prompt.\n", encoding="utf-8")

        for driver in drivers_to_check:
            for condition in CONDITIONS:
                cond_dir = tmp_path / f"{driver}-{condition}"
                repo_dir = cond_dir / "repo"
                env_dir = cond_dir / "_env"
                env_dir.mkdir(parents=True)
                setup_task_repo(dummy_task, repo_dir, condition)
                cargo_home = create_isolated_cargo_home(env_dir)
                rust_bin_dir = create_clean_rust_bin_dir(env_dir)
                zdotdir = create_empty_zdotdir(env_dir)
                mod_bin_dir = (
                    create_cargo_modernize_bin_dir(env_dir, cargo_modernize_bin)
                    if condition == "cargo-modernize"
                    else None
                )
                env = build_clean_env(
                    condition=condition,
                    cargo_home=cargo_home,
                    modernize_bin_dir=mod_bin_dir,
                    rust_bin_dir=rust_bin_dir,
                    zdotdir=zdotdir,
                    driver=driver,
                )

                # Test non-login zsh -c (matching codex allow_login_shell=false + ZDOTDIR).
                which_cm = subprocess.run(
                    ["/bin/zsh", "-c", "command -v cargo-modernize || true"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                cargo_sub = subprocess.run(
                    ["/bin/zsh", "-c", "cargo modernize --version"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                rustc_ver = subprocess.run(
                    ["/bin/zsh", "-c", "rustc --version"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout.strip()
                cargo_185 = subprocess.run(
                    ["/bin/zsh", "-c", "cargo +1.85.0 --version"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                cargo_175 = subprocess.run(
                    ["/bin/zsh", "-c", "cargo +1.75.0 --version"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                dirty = git_status_porcelain(repo_dir).strip()
                claude_skill = repo_dir / ".claude/skills/rust-modern-guidelines/SKILL.md"
                agents_skill = repo_dir / ".agents/skills/rust-modern-guidelines/SKILL.md"

                codex_prompt_skills: list[str] | None = None
                codex_skills_ok = True
                if driver == "codex":
                    codex_prompt_skills = _check_codex_prompt_skills(
                        repo_dir, env, skills_disable_toml
                    )
                    if condition in ("baseline", "prompt-only"):
                        codex_skills_ok = codex_prompt_skills == []
                    else:
                        codex_skills_ok = codex_prompt_skills == ["rust-modern-guidelines"]

                if condition in ("baseline", "prompt-only"):
                    ok = (
                        which_cm == ""
                        and cargo_sub.returncode != 0
                        and "1.98" in rustc_ver
                        and cargo_185.returncode == 0
                        and cargo_175.returncode == 0
                        and dirty == ""
                        and not claude_skill.exists()
                        and not agents_skill.exists()
                        and "/.cargo/bin" not in env["PATH"]
                        and codex_skills_ok
                    )
                else:
                    ok = (
                        bool(which_cm)
                        and Path(which_cm).resolve() == cargo_modernize_bin.resolve()
                        and cargo_sub.returncode == 0
                        and "cargo-modernize" in cargo_sub.stdout
                        and "1.98" in rustc_ver
                        and cargo_185.returncode == 0
                        and cargo_175.returncode == 0
                        and dirty == ""
                        and claude_skill.is_file()
                        and agents_skill.is_file()
                        and "/.cargo/bin" not in env["PATH"]
                        and codex_skills_ok
                    )

                sample_model = (
                    "gpt-6.2-astra"
                    if driver == "codex"
                    else ("claude-opus-5-5-medium" if driver == "agy" else "sonnet")
                )
                sample_cmd = build_driver_command(
                    driver=driver,
                    model=sample_model,
                    condition=condition,
                    prompt="P",
                    codex_skills_disable_toml=skills_disable_toml,
                )
                checks.append(
                    {
                        "driver": driver,
                        "cli_version": get_cli_version(driver, env),
                        "condition": condition,
                        "passed": ok,
                        "which_cargo_modernize": which_cm or None,
                        "cargo_modernize_subcmd_exit": cargo_sub.returncode,
                        "rustc_version": rustc_ver,
                        "cargo_185_ok": cargo_185.returncode == 0,
                        "cargo_175_ok": cargo_175.returncode == 0,
                        "git_status_clean": dirty == "",
                        "claude_skill_present": claude_skill.is_file(),
                        "agents_skill_present": agents_skill.is_file(),
                        "cargo_bin_absent_from_path": "/.cargo/bin" not in env["PATH"],
                        "codex_prompt_visible_skills": codex_prompt_skills,
                        "driver_flags": _redact_cmd_for_manifest(driver, sample_cmd),
                    }
                )

    all_passed = all(c["passed"] for c in checks)
    report = {"verify_isolation_passed": all_passed, "checks": checks}
    print(json.dumps(report, indent=2))
    return 0 if all_passed else 1


def _merge_and_write_manifest(
    *,
    run_root: Path,
    run_id: str,
    new_runs: list[dict[str, Any]],
    dry_run: bool,
) -> Path:
    """Upsert new runs into run_manifest.json so multi-driver batches merge cleanly."""
    manifest_path = run_root / "run_manifest.json"
    merged_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    if manifest_path.is_file():
        try:
            existing = json.loads(manifest_path.read_text(encoding="utf-8"))
            for r in existing.get("runs") or []:
                key = (
                    str(r.get("driver", "")),
                    str(r.get("model", "")),
                    str(r.get("condition", "")),
                    str(r.get("task_id", "")),
                )
                merged_by_key[key] = r
        except (json.JSONDecodeError, OSError):
            pass

    for r in new_runs:
        key = (
            str(r.get("driver", "")),
            str(r.get("model", "")),
            str(r.get("condition", "")),
            str(r.get("task_id", "")),
        )
        merged_by_key[key] = r

    all_runs = sorted(
        merged_by_key.values(),
        key=lambda r: (
            str(r.get("driver", "")),
            str(r.get("model", "")),
            str(r.get("condition", "")),
            str(r.get("task_id", "")),
        ),
    )
    drivers = sorted({str(r.get("driver", "")) for r in all_runs if r.get("driver")})
    models = sorted({str(r.get("model", "")) for r in all_runs if r.get("model")})
    conditions = sorted({str(r.get("condition", "")) for r in all_runs if r.get("condition")})
    tasks = sorted({str(r.get("task_id", "")) for r in all_runs if r.get("task_id")})

    manifest = {
        "run_id": run_id,
        "drivers": drivers,
        "driver": drivers[0] if len(drivers) == 1 else "multi",
        "models": models,
        "conditions": conditions,
        "tasks": tasks,
        "dry_run": dry_run,
        "runs_dir": str(run_root),
        "total_runs": len(all_runs),
        "runs": all_runs,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run isolated headless agent benchmarks for cargo-modernize."
    )
    parser.add_argument(
        "--run-id",
        default=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        help="Unique identifier for this benchmark run (multiple batches merge cleanly).",
    )
    parser.add_argument(
        "--driver",
        choices=DRIVERS,
        default="agy",
        help="Default agent CLI driver when --models omits `driver:` prefix (default: agy).",
    )
    parser.add_argument(
        "--models",
        default="claude-sonnet-5-5-medium,claude-opus-5-5-medium",
        help="Comma-separated model IDs (optionally prefixed with `driver:model`).",
    )
    parser.add_argument(
        "--model-spec",
        action="append",
        default=None,
        help=(
            "Explicit `driver:model` spec(s), comma-separated or repeatable "
            "(e.g. --model-spec codex:gpt-6.2-astra,agy:claude-opus-5-5-medium). "
            "Overrides --models when provided. Codex specs accept optional `@effort`."
        ),
    )
    parser.add_argument(
        "--codex-effort",
        choices=VALID_CODEX_EFFORTS,
        default=DEFAULT_CODEX_EFFORT,
        help=f"Default reasoning effort for codex runs (default: {DEFAULT_CODEX_EFFORT}).",
    )
    parser.add_argument(
        "--conditions",
        default=",".join(CONDITIONS),
        help="Comma-separated subset of baseline,prompt-only,cargo-modernize.",
    )
    parser.add_argument(
        "--tasks",
        default="all",
        help="Comma-separated task IDs or 'all'.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=1,
        help="Number of concurrent benchmark runs (default: 1).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Per-run timeout in seconds (default: 600).",
    )
    parser.add_argument(
        "--runs-root",
        type=Path,
        default=DEFAULT_RUNS_ROOT,
        help=f"Root directory for isolated runs (default: {DEFAULT_RUNS_ROOT}).",
    )
    parser.add_argument(
        "--tasks-dir",
        type=Path,
        default=TASKS_DIR,
        help=f"Tasks directory (default: {TASKS_DIR}).",
    )
    parser.add_argument(
        "--cargo-modernize",
        type=Path,
        default=DEFAULT_CARGO_MODERNIZE_BIN,
        help=f"Path to release cargo-modernize binary (default: {DEFAULT_CARGO_MODERNIZE_BIN}).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Prepare repos and write commands without invoking the agent CLI.",
    )
    parser.add_argument(
        "--verify-isolation",
        action="store_true",
        help="Run a temp-dir isolation self-check for both agy and codex (0 LLM calls) and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.verify_isolation:
        return verify_isolation(args.cargo_modernize)

    specs = parse_model_specs(
        default_driver=args.driver,
        models_arg=args.models,
        model_specs_arg=args.model_spec,
        default_codex_effort=args.codex_effort,
    )
    conditions = [c.strip() for c in args.conditions.split(",") if c.strip()]
    for c in conditions:
        if c not in CONDITIONS:
            raise ValueError(f"Unknown condition {c!r}; valid: {CONDITIONS}")
    task_filters = [t.strip() for t in args.tasks.split(",") if t.strip()]
    task_dirs = discover_tasks(args.tasks_dir, task_filters)

    if not specs:
        raise ValueError("At least one model must be specified via --models or --model-spec")
    if not task_dirs:
        raise ValueError(f"No tasks found under {args.tasks_dir}")

    # Pre-compute codex host skill disable list once if any spec uses codex.
    codex_skills_toml = (
        collect_codex_host_skills_disable_toml()
        if any(s["driver"] == "codex" for s in specs)
        else None
    )

    jobs: list[tuple[dict[str, str], str, Path]] = [
        (spec, condition, task_dir)
        for spec in specs
        for condition in conditions
        for task_dir in task_dirs
    ]

    run_root = args.runs_root / args.run_id
    run_root.mkdir(parents=True, exist_ok=True)
    spec_summary = ", ".join(f"{s['driver']}:{s['model']}" for s in specs)
    print(
        f"[run_benchmark] run_id={args.run_id} specs=[{spec_summary}] "
        f"jobs={len(jobs)} concurrency={args.concurrency} dry_run={args.dry_run}",
        file=sys.stderr,
    )

    results: list[dict[str, Any]] = []

    def _run_job(job: tuple[dict[str, str], str, Path]) -> dict[str, Any]:
        spec, condition, task_dir = job
        print(
            f"[start] driver={spec['driver']} model={spec['model']} "
            f"condition={condition} task={task_dir.name}",
            file=sys.stderr,
            flush=True,
        )
        meta = execute_single_run(
            run_id=args.run_id,
            runs_root=args.runs_root,
            driver=spec["driver"],
            model=spec["model"],
            base_model=spec["base_model"],
            codex_effort=spec["effort"] or args.codex_effort,
            condition=condition,
            task_dir=task_dir,
            cargo_modernize_bin=args.cargo_modernize,
            timeout=args.timeout,
            dry_run=args.dry_run,
            codex_skills_disable_toml=codex_skills_toml,
        )
        print(
            f"[done]  driver={spec['driver']} model={spec['model']} "
            f"condition={condition} task={task_dir.name} "
            f"status={meta.get('status', 'DRY_RUN')} dur={meta.get('duration_seconds', 0)}s "
            f"cm_calls={(meta.get('tool_summary') or {}).get('cargo_modernize', {}).get('count', 0)}",
            file=sys.stderr,
            flush=True,
        )
        return meta

    if args.concurrency <= 1:
        for job in jobs:
            results.append(_run_job(job))
    else:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=args.concurrency
        ) as pool:
            futs = [pool.submit(_run_job, job) for job in jobs]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())

    manifest_path = _merge_and_write_manifest(
        run_root=run_root,
        run_id=args.run_id,
        new_runs=results,
        dry_run=args.dry_run,
    )
    print(f"[run_benchmark] Wrote manifest: {manifest_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
