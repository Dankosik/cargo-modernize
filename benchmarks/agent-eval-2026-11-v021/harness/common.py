"""Shared constants, environment isolation, prompt builders, and telemetry parsers
for the cargo-modernize agent benchmark harness.

Stdlib-only Python 3.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

try:
    import pwd
except ImportError:  # pragma: no cover - non-POSIX fallback
    pwd = None  # type: ignore[assignment]


def _detect_real_user_home() -> Path:
    """Resolve the OS user home directory (independent of profile-overridden $HOME)."""
    if pwd is not None:
        try:
            return Path(pwd.getpwuid(os.getuid()).pw_dir)
        except KeyError:
            pass
    return Path.home()


REAL_USER_HOME = _detect_real_user_home()

REPO_ROOT = Path(__file__).resolve().parents[3]
BENCH_ROOT = Path(__file__).resolve().parents[1]
TASKS_DIR = BENCH_ROOT / "tasks"
RESULTS_DIR = BENCH_ROOT / "results"
DEFAULT_CARGO_MODERNIZE_BIN = REPO_ROOT / "target" / "release" / "cargo-modernize"
SKILL_SOURCE_PATH = REPO_ROOT / "skills" / "rust-modern-guidelines" / "SKILL.md"

DEFAULT_RUSTUP_HOME = Path(
    os.environ.get("RUSTUP_HOME", str(REAL_USER_HOME / ".rustup"))
)
DEFAULT_HOST_CARGO_HOME = Path(
    os.environ.get("CARGO_HOME", str(REAL_USER_HOME / ".cargo"))
)
PREFERRED_RUST_TOOLCHAIN = "1.98.1-aarch64-apple-darwin"
CLAUDE_USER_HOME = REAL_USER_HOME
DEFAULT_CODEX_EFFORT = "medium"

CONDITIONS: tuple[str, ...] = ("baseline", "prompt-only", "cargo-modernize")
DRIVERS: tuple[str, ...] = ("agy", "codex", "claude")

PROMPT_ONLY_SUFFIX = (
    "Write modern, idiomatic Rust taking full advantage of standard-library "
    "and language features stabilized up to this crate's declared "
    "`rust-version` (MSRV) and `edition`, while strictly respecting "
    "`#![no_std]`, MSRV, and public SemVer constraints."
)

CARGO_MODERNIZE_SUFFIX = (
    "This repository has the `rust-modern-guidelines` skill installed and "
    "`cargo-modernize` available on PATH. Follow the `rust-modern-guidelines` "
    "workflow: load the compact index with "
    "`cargo modernize guidelines list --impact high --format compact`, fetch "
    "exact details for relevant IDs in a single batched "
    "`cargo modernize explain <ids...>` call, implement your changes (you may "
    "optionally use `cargo modernize --fix --verify` for machine-applicable "
    "fixes), and verify your changes with `cargo modernize --diff --format compact` "
    "before finishing."
)

_CARGO_MODERNIZE_CMD_RE = re.compile(
    r"(?:^|[;&|(\s`'\"])(?:/[^\s'\"]*/)?cargo(?:-|\s+)modernize(?=$|[\s;&|)'\"`])([^\n;&|]*)"
)


def resolve_rust_toolchain_bin(rustup_home: Path = DEFAULT_RUSTUP_HOME) -> Path:
    """Locate the Rust 1.98.1 toolchain bin dir (never ~/.cargo/bin)."""
    preferred = rustup_home / "toolchains" / PREFERRED_RUST_TOOLCHAIN / "bin"
    if preferred.is_dir():
        return preferred
    toolchains_dir = rustup_home / "toolchains"
    if toolchains_dir.is_dir():
        for pattern in ("1.98.*", "stable-*"):
            matches = sorted(toolchains_dir.glob(pattern))
            for candidate in matches:
                bin_dir = candidate / "bin"
                if (bin_dir / "cargo").is_file() and (bin_dir / "rustc").is_file():
                    return bin_dir
    raise FileNotFoundError(
        f"Could not find Rust toolchain bin directory under {rustup_home}/toolchains"
    )


def build_condition_prompt(base_prompt: str, condition: str) -> str:
    """Build exact prompt for baseline / prompt-only / cargo-modernize."""
    clean = base_prompt.rstrip()
    if condition == "baseline":
        return clean + "\n"
    if condition == "prompt-only":
        return f"{clean}\n\n{PROMPT_ONLY_SUFFIX}\n"
    if condition == "cargo-modernize":
        return f"{clean}\n\n{CARGO_MODERNIZE_SUFFIX}\n"
    raise ValueError(f"Unknown condition: {condition!r} (expected one of {CONDITIONS})")


def create_isolated_cargo_home(
    base_dir: Path,
    host_cargo_home: Path = DEFAULT_HOST_CARGO_HOME,
) -> Path:
    """Create a CARGO_HOME sharing registry/git cache but with NO bin/ directory.

    Cargo hardcodes `$CARGO_HOME/bin` as a fallback search path for subcommands
    (`cargo modernize`). Using an isolated CARGO_HOME without `bin/` prevents a
    preinstalled `~/.cargo/bin/cargo-modernize` from leaking into baseline or
    prompt-only runs while preserving offline crate cache resolution.
    """
    cargo_home = base_dir / "cargo_home"
    if cargo_home.exists():
        shutil.rmtree(cargo_home)
    cargo_home.mkdir(parents=True, exist_ok=True)
    for item in ("registry", "git", "config.toml", "config"):
        src = host_cargo_home / item
        if src.exists():
            os.symlink(src, cargo_home / item)
    return cargo_home


def create_cargo_modernize_bin_dir(
    base_dir: Path,
    bin_path: Path = DEFAULT_CARGO_MODERNIZE_BIN,
) -> Path:
    """Create a temp bin dir symlinking ONLY the target cargo-modernize binary."""
    resolved = bin_path.resolve()
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise FileNotFoundError(
            f"cargo-modernize binary not found or not executable: {resolved}"
        )
    bin_dir = base_dir / "modernize_bin"
    if bin_dir.exists():
        shutil.rmtree(bin_dir)
    bin_dir.mkdir(parents=True, exist_ok=True)
    os.symlink(resolved, bin_dir / "cargo-modernize")
    return bin_dir


RUSTUP_PROXY_TOOLS: tuple[str, ...] = (
    "rustup",
    "cargo",
    "rustc",
    "rustdoc",
    "rustfmt",
    "cargo-fmt",
    "cargo-clippy",
    "clippy-driver",
)


def create_clean_rust_bin_dir(
    base_dir: Path,
    host_cargo_home: Path = DEFAULT_HOST_CARGO_HOME,
    rustup_home: Path = DEFAULT_RUSTUP_HOME,
) -> Path:
    """Create a clean Rust toolchain bin dir with rustup proxies (NO cargo-modernize).

    Symlinking the standard rustup proxies (`cargo`, `rustc`, `cargo-clippy`,
    `rustup`, etc.) preserves `+toolchain` selection (e.g. `cargo +1.85.0`)
    while strictly excluding `~/.cargo/bin/cargo-modernize`. Falls back to the
    direct toolchain `bin/` directory if `rustup` binary is not present.
    """
    rustup_bin = host_cargo_home / "bin" / "rustup"
    if rustup_bin.is_file() and os.access(rustup_bin, os.X_OK):
        shim_dir = base_dir / "rust_bin"
        if shim_dir.exists():
            shutil.rmtree(shim_dir)
        shim_dir.mkdir(parents=True, exist_ok=True)
        for tool in RUSTUP_PROXY_TOOLS:
            os.symlink(rustup_bin, shim_dir / tool)
        return shim_dir
    return resolve_rust_toolchain_bin(rustup_home)


def _semver_sort_key(path: Path) -> tuple[int, ...]:
    """Extract numeric version tuple from nvm node version directory names."""
    version_dir = path.parent.parent.name.lstrip("v")
    parts: list[int] = []
    for seg in version_dir.split("."):
        try:
            parts.append(int(seg))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def resolve_codex_bin() -> Path:
    """Locate the installed codex CLI binary (PATH first, then highest nvm node version)."""
    found = shutil.which("codex")
    if found:
        return Path(found)
    nvm_candidates = sorted(
        (REAL_USER_HOME / ".nvm" / "versions" / "node").glob("*/bin/codex"),
        key=_semver_sort_key,
        reverse=True,
    )
    for cand in nvm_candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    raise FileNotFoundError(
        "Could not find codex binary on PATH or under ~/.nvm/versions/node/*/bin/codex"
    )


def collect_codex_host_skills_disable_toml(user_home: Path = CLAUDE_USER_HOME) -> str:
    """Build TOML array disabling every host/user/system Codex SKILL.md.

    Project skills under `<repo>/.agents/skills/` are NOT included, so:
    - `baseline` / `prompt-only` (no repo `.agents/skills/`) -> 0 visible skills
    - `cargo-modernize` (repo `.agents/skills/rust-modern-guidelines/SKILL.md`) -> 1 visible skill
    """
    patterns = (
        str(user_home / ".codex" / "skills" / "*" / "SKILL.md"),
        str(user_home / ".codex" / "skills" / ".system" / "*" / "SKILL.md"),
        str(user_home / ".agents" / "skills" / "*" / "SKILL.md"),
    )
    entries: list[str] = []
    seen: set[str] = set()
    for pat in patterns:
        for match in sorted(glob.glob(pat)):
            if match in seen:
                continue
            seen.add(match)
            entries.append("{path = " + json.dumps(match) + ", enabled = false}")
    return "[" + ", ".join(entries) + "]"


def create_empty_zdotdir(base_dir: Path) -> Path:
    """Create an empty ZDOTDIR so zsh shells never source ~/.zprofile or ~/.zshrc."""
    zdotdir = base_dir / "zdotdir"
    if zdotdir.exists():
        shutil.rmtree(zdotdir)
    zdotdir.mkdir(parents=True, exist_ok=True)
    return zdotdir


def build_clean_env(
    *,
    condition: str,
    cargo_home: Path,
    modernize_bin_dir: Path | None = None,
    rust_bin_dir: Path | None = None,
    zdotdir: Path | None = None,
    driver: str = "agy",
    cargo_target_dir: Path | None = None,
    rustup_home: Path = DEFAULT_RUSTUP_HOME,
) -> dict[str, str]:
    """Construct a clean subprocess environment with strict cargo-modernize isolation."""
    rust_bin = rust_bin_dir if rust_bin_dir is not None else resolve_rust_toolchain_bin(rustup_home)
    path_parts: list[str] = []
    if condition == "cargo-modernize":
        if modernize_bin_dir is None:
            raise ValueError("modernize_bin_dir is required for cargo-modernize condition")
        path_parts.append(str(modernize_bin_dir))
    path_parts.append(str(rust_bin))
    if driver == "codex":
        codex_bin_dir = resolve_codex_bin().parent
        path_parts.append(str(codex_bin_dir))
    path_parts.extend(
        [
            str(REAL_USER_HOME / ".local" / "bin"),
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
        ]
    )

    env = dict(os.environ)
    env["PATH"] = ":".join(path_parts)
    env["RUSTUP_HOME"] = str(rustup_home)
    env["RUSTUP_TOOLCHAIN"] = PREFERRED_RUST_TOOLCHAIN
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TERM_COLOR"] = "never"
    env["NO_COLOR"] = "1"
    if zdotdir is not None:
        env["ZDOTDIR"] = str(zdotdir)
    if cargo_target_dir is not None:
        env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    else:
        env.pop("CARGO_TARGET_DIR", None)

    if driver == "claude":
        env["HOME"] = str(CLAUDE_USER_HOME)
        env.pop("CLAUDE_CONFIG_DIR", None)
    elif driver == "codex":
        env["HOME"] = str(CLAUDE_USER_HOME)
        env.pop("CODEX_HOME", None)
    elif driver == "agy":
        # Preserve active Antigravity profile HOME so agy auth works.
        pass
    else:
        raise ValueError(f"Unknown driver: {driver!r} (expected one of {DRIVERS})")

    return env


def discover_tasks(
    tasks_dir: Path = TASKS_DIR,
    filter_ids: list[str] | None = None,
) -> list[Path]:
    """Return sorted task directories containing prompt.md and grade.py."""
    if not tasks_dir.is_dir():
        raise FileNotFoundError(f"Tasks directory does not exist: {tasks_dir}")
    all_tasks = sorted(
        p
        for p in tasks_dir.iterdir()
        if p.is_dir() and (p / "prompt.md").is_file() and (p / "grade.py").is_file()
    )
    if not filter_ids or filter_ids == ["all"]:
        return all_tasks
    wanted = set(filter_ids)
    selected = [p for p in all_tasks if p.name in wanted]
    missing = sorted(wanted - {p.name for p in selected})
    if missing:
        available = [p.name for p in all_tasks]
        raise ValueError(
            f"Unknown task id(s): {missing}. Available tasks: {available}"
        )
    return selected


def get_cli_version(driver: str, env: dict[str, str]) -> str:
    """Query the exact version string of the agent CLI binary."""
    exe = str(resolve_codex_bin()) if driver == "codex" else driver
    cmd = [exe, "--version"]
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        out = (proc.stdout or proc.stderr).strip()
        return out.splitlines()[0] if out else f"unknown (exit={proc.returncode})"
    except Exception as exc:  # pragma: no cover - defensive
        return f"error: {exc}"


def _unwrap_json_string(val: Any) -> str:
    if not isinstance(val, str):
        return str(val)
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            parsed = json.loads(val)
            if isinstance(parsed, str):
                return parsed
        except json.JSONDecodeError:
            pass
    return val


def classify_cargo_modernize_subcommand(args_tail: str) -> str:
    """Classify a `cargo modernize ...` invocation into its primary subcommand."""
    tokens = [t.strip("'\"`") for t in args_tail.strip().split() if t.strip("'\"`")]
    if not tokens:
        return "scan"
    first = tokens[0]
    if first in ("guidelines", "explain", "why"):
        return first
    if "--diff" in tokens:
        return "diff"
    if "--version" in tokens or "-V" in tokens:
        return "version"
    if "--help" in tokens or "-h" in tokens:
        return "help"
    return "scan"


def summarize_shell_commands(commands: list[str]) -> dict[str, Any]:
    """Extract cargo-modernize invocation counts and subcommands from shell calls."""
    cm_calls: list[dict[str, str]] = []
    by_subcommand: dict[str, int] = {}
    for cmd in commands:
        for match in _CARGO_MODERNIZE_CMD_RE.finditer(cmd):
            tail = match.group(1).strip()
            sub = classify_cargo_modernize_subcommand(tail)
            cm_calls.append({"subcommand": sub, "command": cmd.strip()})
            by_subcommand[sub] = by_subcommand.get(sub, 0) + 1
    return {
        "count": len(cm_calls),
        "by_subcommand": by_subcommand,
        "invocations": cm_calls,
    }


def parse_agy_stream_output(raw_stdout: str) -> dict[str, Any]:
    """Parse `agy --output-format stream-json` NDJSON (or single-JSON fallback)."""
    result_obj: dict[str, Any] | None = None
    conversation_id: str | None = None
    step_events = 0

    lines = [ln.strip() for ln in raw_stdout.splitlines() if ln.strip()]
    for ln in lines:
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("conversation_id") and not conversation_id:
            conversation_id = str(obj["conversation_id"])
        event = obj.get("event")
        if event == "step_update":
            step_events += 1
        elif event == "result" and isinstance(obj.get("result"), dict):
            result_obj = obj["result"]
        elif "status" in obj and "usage" in obj and "conversation_id" in obj:
            # Plain `--output-format json` fallback.
            result_obj = obj

    if result_obj is None:
        return {
            "conversation_id": conversation_id,
            "status": "PARSE_ERROR",
            "response": raw_stdout[-2000:] if raw_stdout else "",
            "duration_seconds": None,
            "num_turns": None,
            "usage": {},
            "step_events": step_events,
        }

    usage_raw = result_obj.get("usage") or {}
    usage = {
        "input_tokens": int(usage_raw.get("input_tokens", 0) or 0),
        "output_tokens": int(usage_raw.get("output_tokens", 0) or 0),
        "thinking_tokens": int(usage_raw.get("thinking_tokens", 0) or 0),
        "cache_read_tokens": int(usage_raw.get("cache_read_tokens", 0) or 0),
        "cache_creation_tokens": int(usage_raw.get("cache_creation_tokens", 0) or 0),
        "total_tokens": int(usage_raw.get("total_tokens", 0) or 0),
    }
    return {
        "conversation_id": result_obj.get("conversation_id") or conversation_id,
        "status": result_obj.get("status", "UNKNOWN"),
        "response": result_obj.get("response", ""),
        "duration_seconds": result_obj.get("duration_seconds"),
        "num_turns": result_obj.get("num_turns"),
        "usage": usage,
        "step_events": step_events,
    }


def parse_agy_transcript(
    conversation_id: str | None,
    home_dir: str | None = None,
) -> dict[str, Any]:
    """Parse tool calls, resolved model(s), and cargo-modernize usage from agy transcript."""
    if not conversation_id:
        return {
            "transcript_path": None,
            "resolved_models": [],
            "llm_steps": 0,
            "tool_calls_total": 0,
            "tool_calls_by_name": {},
            "skill_read": False,
            "shell_commands_count": 0,
            "cargo_modernize": {"count": 0, "by_subcommand": {}, "invocations": []},
        }

    base_home = Path(home_dir) if home_dir else Path(os.environ.get("HOME", ""))
    transcript_path = (
        base_home
        / ".gemini"
        / "antigravity-cli"
        / "brain"
        / conversation_id
        / ".system_generated"
        / "logs"
        / "transcript.jsonl"
    )
    if not transcript_path.is_file():
        return {
            "transcript_path": None,
            "resolved_models": [],
            "llm_steps": 0,
            "tool_calls_total": 0,
            "tool_calls_by_name": {},
            "skill_read": False,
            "shell_commands_count": 0,
            "cargo_modernize": {"count": 0, "by_subcommand": {}, "invocations": []},
        }

    resolved_models: list[str] = []
    tool_calls_by_name: dict[str, int] = {}
    shell_commands: list[str] = []
    skill_read = False
    llm_steps = 0
    total_tool_calls = 0

    for line in transcript_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            step = json.loads(line)
        except json.JSONDecodeError:
            continue
        if step.get("type") == "PLANNER_RESPONSE":
            llm_steps += 1
            model = step.get("model")
            if isinstance(model, str) and model and model not in resolved_models:
                resolved_models.append(model)
            for tc in step.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                name = str(tc.get("name", "unknown"))
                total_tool_calls += 1
                tool_calls_by_name[name] = tool_calls_by_name.get(name, 0) + 1
                args = tc.get("args") or {}
                if not isinstance(args, dict):
                    continue
                if name == "run_command":
                    cmd_str = _unwrap_json_string(args.get("CommandLine", ""))
                    if cmd_str:
                        shell_commands.append(cmd_str)
                        if "rust-modern-guidelines" in cmd_str and "SKILL.md" in cmd_str:
                            skill_read = True
                elif name == "read_file":
                    path_str = _unwrap_json_string(args.get("Path", ""))
                    if "rust-modern-guidelines" in path_str and "SKILL.md" in path_str:
                        skill_read = True

    return {
        "transcript_path": str(transcript_path),
        "resolved_models": resolved_models,
        "llm_steps": llm_steps,
        "tool_calls_total": total_tool_calls,
        "tool_calls_by_name": tool_calls_by_name,
        "skill_read": skill_read,
        "shell_commands_count": len(shell_commands),
        "cargo_modernize": summarize_shell_commands(shell_commands),
    }


def parse_claude_output(raw_stdout: str) -> dict[str, Any]:
    """Parse `claude -p --output-format json` or `stream-json` output."""
    result_obj: dict[str, Any] | None = None
    tool_calls_by_name: dict[str, int] = {}
    shell_commands: list[str] = []
    skill_read = False
    total_tool_calls = 0

    lines = [ln.strip() for ln in raw_stdout.splitlines() if ln.strip()]
    for ln in lines:
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        obj_type = obj.get("type")
        if obj_type == "result":
            result_obj = obj
        elif obj_type == "assistant":
            message = obj.get("message") or {}
            for block in message.get("content") or []:
                if not isinstance(block, dict) or block.get("type") != "tool_use":
                    continue
                name = str(block.get("name", "unknown"))
                total_tool_calls += 1
                tool_calls_by_name[name] = tool_calls_by_name.get(name, 0) + 1
                inp = block.get("input") or {}
                if not isinstance(inp, dict):
                    continue
                if name == "Bash":
                    cmd_str = str(inp.get("command", ""))
                    if cmd_str:
                        shell_commands.append(cmd_str)
                        if "rust-modern-guidelines" in cmd_str and "SKILL.md" in cmd_str:
                            skill_read = True
                elif name == "Read":
                    path_str = str(inp.get("file_path", ""))
                    if "rust-modern-guidelines" in path_str and "SKILL.md" in path_str:
                        skill_read = True
                elif name == "Skill":
                    skill_name = str(inp.get("skill", ""))
                    if "rust-modern-guidelines" in skill_name:
                        skill_read = True

    if result_obj is None:
        return {
            "session_id": None,
            "status": "PARSE_ERROR",
            "is_error": True,
            "response": raw_stdout[-2000:] if raw_stdout else "",
            "duration_seconds": None,
            "num_turns": None,
            "total_cost_usd": None,
            "resolved_models": [],
            "usage": {},
            "permission_denials": [],
            "tool_summary": {
                "transcript_path": None,
                "resolved_models": [],
                "llm_steps": 0,
                "tool_calls_total": total_tool_calls,
                "tool_calls_by_name": tool_calls_by_name,
                "skill_read": skill_read,
                "shell_commands_count": len(shell_commands),
                "cargo_modernize": summarize_shell_commands(shell_commands),
            },
        }

    usage_raw = result_obj.get("usage") or {}
    in_tok = int(usage_raw.get("input_tokens", 0) or 0)
    out_tok = int(usage_raw.get("output_tokens", 0) or 0)
    cache_read = int(usage_raw.get("cache_read_input_tokens", 0) or 0)
    cache_create = int(usage_raw.get("cache_creation_input_tokens", 0) or 0)
    out_details = usage_raw.get("output_tokens_details") or {}
    thinking_tok = int(out_details.get("thinking_tokens", 0) or 0)
    usage = {
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "thinking_tokens": thinking_tok,
        "cache_read_tokens": cache_read,
        "cache_creation_tokens": cache_create,
        "total_tokens": in_tok + out_tok + cache_read + cache_create,
    }
    model_usage = result_obj.get("modelUsage") or {}
    resolved_models = list(model_usage.keys()) if isinstance(model_usage, dict) else []
    dur_ms = result_obj.get("duration_ms")
    duration_seconds = (float(dur_ms) / 1000.0) if dur_ms is not None else None
    is_error = bool(result_obj.get("is_error", False))

    return {
        "session_id": result_obj.get("session_id"),
        "status": "ERROR" if is_error else "SUCCESS",
        "is_error": is_error,
        "response": result_obj.get("result", ""),
        "duration_seconds": duration_seconds,
        "num_turns": result_obj.get("num_turns"),
        "total_cost_usd": result_obj.get("total_cost_usd"),
        "resolved_models": resolved_models,
        "usage": usage,
        "permission_denials": result_obj.get("permission_denials") or [],
        "tool_summary": {
            "transcript_path": None,
            "resolved_models": resolved_models,
            "llm_steps": int(result_obj.get("num_turns", 0) or 0),
            "tool_calls_total": total_tool_calls,
            "tool_calls_by_name": tool_calls_by_name,
            "skill_read": skill_read,
            "shell_commands_count": len(shell_commands),
            "cargo_modernize": summarize_shell_commands(shell_commands),
        },
    }


def parse_codex_jsonl_output(raw_stdout: str, requested_model: str) -> dict[str, Any]:
    """Parse `codex exec --json` NDJSON output for usage, commands, and status."""
    thread_id: str | None = None
    turns_started = 0
    turns_completed = 0
    errors: list[str] = []
    last_agent_message = ""
    tool_calls_by_name: dict[str, int] = {}
    shell_commands: list[str] = []
    skill_read = False
    total_tool_calls = 0

    in_tok = 0
    cached_in_tok = 0
    cache_write_tok = 0
    out_tok = 0
    reasoning_tok = 0
    saw_usage = False

    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        ev_type = obj.get("type")
        if ev_type == "thread.started":
            tid = obj.get("thread_id")
            if tid:
                thread_id = str(tid)
        elif ev_type == "turn.started":
            turns_started += 1
        elif ev_type == "turn.completed":
            turns_completed += 1
            usage_raw = obj.get("usage") or {}
            if isinstance(usage_raw, dict) and usage_raw:
                saw_usage = True
                in_tok += int(usage_raw.get("input_tokens", 0) or 0)
                cached_in_tok += int(usage_raw.get("cached_input_tokens", 0) or 0)
                cache_write_tok += int(usage_raw.get("cache_write_input_tokens", 0) or 0)
                out_tok += int(usage_raw.get("output_tokens", 0) or 0)
                reasoning_tok += int(usage_raw.get("reasoning_output_tokens", 0) or 0)
        elif ev_type == "turn.failed":
            err = obj.get("error") or {}
            msg = err.get("message") if isinstance(err, dict) else str(err)
            if msg:
                errors.append(str(msg))
        elif ev_type == "error":
            msg = obj.get("message")
            if msg:
                errors.append(str(msg))
        elif ev_type == "item.completed":
            item = obj.get("item") or {}
            if not isinstance(item, dict):
                continue
            item_type = str(item.get("type", ""))
            if item_type == "agent_message":
                text = item.get("text")
                if isinstance(text, str):
                    last_agent_message = text
            elif item_type == "command_execution":
                total_tool_calls += 1
                tool_calls_by_name["command_execution"] = (
                    tool_calls_by_name.get("command_execution", 0) + 1
                )
                cmd_str = str(item.get("command", ""))
                if cmd_str:
                    shell_commands.append(cmd_str)
                    if "rust-modern-guidelines" in cmd_str and "SKILL.md" in cmd_str:
                        skill_read = True
            elif item_type == "error":
                msg = item.get("message")
                if msg:
                    errors.append(str(msg))
            elif item_type and item_type not in ("reasoning",):
                total_tool_calls += 1
                tool_calls_by_name[item_type] = tool_calls_by_name.get(item_type, 0) + 1
                raw_item = json.dumps(item)
                if "rust-modern-guidelines" in raw_item and "SKILL.md" in raw_item:
                    skill_read = True

    if turns_completed > 0 and not any(
        ev.startswith("unexpected status") or "usage limit" in ev.lower() for ev in errors
    ):
        status = "SUCCESS"
    elif errors:
        status = "ERROR"
    elif thread_id is None:
        status = "PARSE_ERROR"
    else:
        status = "ERROR"

    usage = (
        {
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "thinking_tokens": reasoning_tok,
            "cache_read_tokens": cached_in_tok,
            "cache_creation_tokens": cache_write_tok,
            "total_tokens": in_tok + out_tok,
        }
        if saw_usage
        else {}
    )

    return {
        "session_id": thread_id,
        "status": status,
        "response": last_agent_message,
        "num_turns": turns_completed or turns_started or None,
        "resolved_models": [requested_model],
        "usage": usage,
        "errors": errors,
        "tool_summary": {
            "transcript_path": None,
            "resolved_models": [requested_model],
            "llm_steps": turns_completed or turns_started,
            "tool_calls_total": total_tool_calls,
            "tool_calls_by_name": tool_calls_by_name,
            "skill_read": skill_read,
            "shell_commands_count": len(shell_commands),
            "cargo_modernize": summarize_shell_commands(shell_commands),
        },
    }


def git_status_porcelain(repo_dir: Path) -> str:
    """Return raw `git status --porcelain` output for a git repo."""
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def capture_git_diff_without_mutating_index(
    repo_dir: Path,
    base_ref: str,
    tmp_index_dir: Path,
) -> tuple[str, list[str]]:
    """Capture a complete unified diff (tracked + new untracked non-ignored files)
    against `base_ref` using a temporary GIT_INDEX_FILE so `repo/.git/index` is
    never modified.
    """
    tmp_index_dir.mkdir(parents=True, exist_ok=True)
    tmp_index = tmp_index_dir / "tmp_git_index"
    if tmp_index.exists():
        tmp_index.unlink()

    env = dict(os.environ)
    env["GIT_INDEX_FILE"] = str(tmp_index)
    try:
        subprocess.run(
            ["git", "-C", str(repo_dir), "read-tree", base_ref],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo_dir), "add", "-A"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        diff_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "diff", "--cached", "--no-color", base_ref],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        names_proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_dir),
                "diff",
                "--cached",
                "--name-only",
                base_ref,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        changed = [ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()]
        return diff_proc.stdout, changed
    finally:
        if tmp_index.exists():
            tmp_index.unlink()
