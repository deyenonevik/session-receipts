"""Reader for Codex logs: ~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl.

Codex compresses older logs in place to rollout-*.jsonl.zst. Python 3.14 reads
those from the standard library; on older Python each one shows as a session
with a note, so the gap is visible instead of silent.

Reads the `item_completed` events (Codex's own record of each finished step),
not the raw model calls: those wrap shell commands inside JavaScript and change
shape between versions. The format is undocumented, so anything unknown is
noted on the session instead of guessed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .model import Action, Denial, Prompt, Ref, Session, Tokens
from .redact import clip, tail
from .window import Window, iso

try:
    from compression import zstd  # standard library from Python 3.14
except ImportError:
    zstd = None

ZST_NOTE = "Compressed Codex log (.jsonl.zst) needs Python 3.14 or later: not read"

DEFAULT_ROOT = Path.home() / ".codex" / "sessions"

BLOCKED = {"declined", "rejected", "denied", "aborted_by_user"}


def find_logs(window: Window, root: Path = DEFAULT_ROOT) -> list[Path]:
    if not root.is_dir():
        return []
    since = window.start_epoch
    plain = {p for p in root.glob("*/*/*/*.jsonl")}
    packed = {p for p in root.glob("*/*/*/*.jsonl.zst") if p.with_suffix("") not in plain}
    return sorted(p for p in plain | packed if p.stat().st_mtime >= since)


def _open(path: Path):
    if path.suffix == ".zst":
        return zstd.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def read_session(path: Path, window: Window) -> Session:
    s = Session(tool="codex", id=path.name.removesuffix(".zst").removesuffix(".jsonl"), cwd="", log=str(path))
    if path.suffix == ".zst" and zstd is None:
        s.started = s.ended = iso(path.stat().st_mtime)  # when the file was last written: the best date there is
        s.notes.append(ZST_NOTE)
        return s
    seen_responses: set[str] = set()
    items = 0
    bad_lines = 0
    unknown: set[str] = set()
    meta_seen = False
    subagent = ""
    has_records = False
    model_now = ""
    records: list[tuple[str, Tokens, str]] = []  # tokens per reply
    counted: list[tuple[str, Tokens, str]] = []  # the same from the running total: older logs have only that
    total: dict | None = None

    with _open(path) as fh:
        for n, line in enumerate(fh, 1):
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            if not isinstance(d, dict):
                continue
            kind = d.get("type")
            p = d.get("payload") if isinstance(d.get("payload"), dict) else {}
            ts = d.get("timestamp")

            if kind == "session_meta":
                if not meta_seen:  # a forked session also carries its parent's session_meta further down
                    s.id = p.get("id") or s.id
                    s.app = str(p.get("originator") or "")
                    source = p.get("source")
                    if isinstance(source, dict) and "subagent" in source:
                        sub = source["subagent"]
                        subagent = f"Subagent: {sub['other']}" if isinstance(sub, dict) and sub.get("other") else "Subagent"
                    meta_seen = True
                s.cwd = p.get("cwd") or s.cwd
                continue
            if kind == "turn_context":
                model = p.get("model")
                model_now = model or model_now
                if model and model not in s.models:
                    s.models.append(model)
                sandbox = p.get("sandbox_policy") if isinstance(p.get("sandbox_policy"), dict) else {}
                s.permission_mode = f"approval {p.get('approval_policy', '?')} · sandbox {sandbox.get('type', '?')}"
                s.cwd = p.get("cwd") or s.cwd
                continue

            if kind == "event_msg" and p.get("type") == "token_count" and isinstance(p.get("info"), dict):
                now = p["info"].get("total_token_usage") or {}
                # A continued session starts from its parent's total, so the first step is the last reply only.
                step = (p["info"].get("last_token_usage") or now) if total is None else _since(total, now)
                total = now
                if window.has(ts):
                    counted.append((iso(ts), _tokens(step), model_now))
                continue
            if kind == "token_usage_record":
                has_records = True

            if not window.has(ts):
                continue
            at = iso(ts)
            ref = Ref(str(path), n)

            if kind == "token_usage_record":
                rid = p.get("response_id") or f"line{n}"
                u = p.get("usage") if isinstance(p.get("usage"), dict) else None
                if u and rid not in seen_responses:
                    seen_responses.add(rid)
                    records.append((at, _tokens(u), model_now))
                continue

            if kind == "event_msg" and p.get("type") == "item_completed" and isinstance(p.get("item"), dict):
                items += 1
                s.started = min(s.started or at, at)
                s.ended = max(s.ended, at)
                _item(p["item"], at, ref, s, unknown)

    used = records if has_records else counted
    for at, t, model in used:
        s.spend(at, t, model)
    if used and not s.started:  # tokens but no steps we can read
        s.started, s.ended = used[0][0], used[-1][0]
    if subagent and not s.prompts:
        s.helper = True
        s.title = s.title or subagent
    if bad_lines:
        s.notes.append(f"{bad_lines} unreadable line(s)")
    if items == 0 and path.stat().st_size > 0 and window.has(_first_ts(path)):
        s.notes.append("No item_completed events: older Codex log format, steps not read")
    if unknown:
        s.notes.append("Unknown Codex step types skipped: " + ", ".join(sorted(unknown)))
    s.actions.sort(key=lambda a: a.at)
    return s


def _tokens(u: dict) -> Tokens:
    cached = u.get("cached_input_tokens") or 0
    return Tokens(
        input=max((u.get("input_tokens") or 0) - cached, 0),  # Codex counts cached inside input
        cache_read=cached,
        cache_write=u.get("cache_write_input_tokens") or 0,
        output=u.get("output_tokens") or 0,
        reasoning=u.get("reasoning_output_tokens") or 0,
    )


def _since(before: dict, now: dict) -> dict:
    """What the running total grew by. It can repeat, or start again from zero."""
    if (now.get("total_tokens") or 0) < (before.get("total_tokens") or 0):
        return now
    return {k: max((v or 0) - (before.get(k) or 0), 0) for k, v in now.items()}


def _item(item: dict, at: str, ref: Ref, s: Session, unknown: set[str]) -> None:
    t = item.get("type")
    status = str(item.get("status") or "completed")

    if t == "UserMessage":
        text = " ".join(c.get("text", "") for c in item.get("content") or [] if isinstance(c, dict)).strip()
        if text:
            s.prompts.append(Prompt(at=at, text=text, ref=ref))
        return

    if t == "CommandExecution":
        a = Action(at, "command", "exec", _command(item.get("command")), ref,
                   shell="powershell" if _runs_powershell(item.get("command")) else "")
        if status != "completed":
            a.ok = False
            out = str(item.get("aggregated_output") or "").strip()
            a.error = f"exit {item.get('exit_code')}: {tail(out, 300)}" if status == "failed" else status
    elif t == "FileChange":
        changes = item.get("changes") if isinstance(item.get("changes"), dict) else {}
        files = sorted(changes)
        a = Action(at, "edit", "apply_patch", clip(", ".join(files), 200), ref, files=files)
        if status != "completed":
            a.ok = False
            a.error = clip(str(item.get("stderr") or status), 300)
    elif t == "McpToolCall":
        name = f"{item.get('server', '?')}.{item.get('tool', '?')}"
        args = item.get("arguments")
        detail = clip(json.dumps(args, ensure_ascii=False), 200) if args is not None else ""
        a = Action(at, "tool", name, detail, ref)
        if status != "completed":
            a.ok = False
            a.error = clip(str(item.get("error") or status), 300)
    elif t == "Extension":
        kind = str(item.get("kind") or "")
        a = Action(at, "web" if kind.startswith("web") else "tool", kind or "extension", clip(str(item.get("query") or ""), 200), ref)
    elif t in ("Reasoning", "AgentMessage", "Plan", "ContextCompaction"):
        return
    else:
        unknown.add(str(t))
        return

    s.actions.append(a)
    if status in BLOCKED:
        s.denials.append(Denial(at=at, what=a.detail, reason=status, source="user" if "user" in status else "permission", ref=ref))


def _runs_powershell(cmd) -> bool:
    """['C:\\...\\pwsh.exe', '-Command', 'git push']"""
    return (isinstance(cmd, list) and len(cmd) >= 3 and str(cmd[-2]).lower() in ("-command", "-c")
            and bool(re.search(r"(^|[\\/])(powershell|pwsh)(\.exe)?$", str(cmd[0]), re.I)))


def _command(cmd) -> str:
    """['/bin/zsh', '-lc', 'git push'] -> 'git push'."""
    if _runs_powershell(cmd):
        return str(cmd[-1])
    if isinstance(cmd, list):
        if len(cmd) >= 3 and cmd[1] in ("-c", "-lc", "-l"):
            return str(cmd[-1])
        return " ".join(str(c) for c in cmd)
    return str(cmd or "")


def _first_ts(path: Path):
    with _open(path) as fh:
        for line in fh:
            try:
                return json.loads(line).get("timestamp")
            except (json.JSONDecodeError, AttributeError):
                return None
    return None


def read_all(window: Window, root: Path = DEFAULT_ROOT) -> list[Session]:
    sessions = (read_session(p, window) for p in find_logs(window, root))
    return [s for s in sessions if not s.empty() or s.tokens.total or any("not read" in n for n in s.notes)]
