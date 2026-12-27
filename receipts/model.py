"""One session shape, whichever tool wrote the log."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .window import parse_ts


@dataclass
class Ref:
    """Where a fact came from: the log file and line number. This is the proof."""

    file: str
    line: int


@dataclass
class Prompt:
    at: str
    text: str
    ref: Ref
    kind: str = "typed"  # typed | slash | shell | agent (another session wrote it)


@dataclass
class Action:
    at: str
    kind: str  # command | edit | read | search | web | agent | tool
    name: str  # tool name as the agent called it (Bash, Edit, exec, mcp server.tool)
    detail: str  # the command, path or short summary
    ref: Ref
    files: list[str] = field(default_factory=list)
    ok: bool = True
    error: str = ""
    by_subagent: bool = False
    why: str = ""  # the agent's own one-line reason (Bash description): its claim, not a fact
    shell: str = ""  # "powershell" when that ran the command; its quoting differs from sh


@dataclass
class Denial:
    """An action that was blocked: a hook, a permission check or the user said no."""

    at: str
    what: str
    reason: str
    source: str  # hook | permission | user | sandbox
    ref: Ref


@dataclass
class Tokens:
    input: int = 0
    cache_read: int = 0
    cache_write: int = 0
    output: int = 0
    reasoning: int = 0  # Codex reports it apart; for Claude it sits inside output

    def add(self, other: "Tokens") -> None:
        for k in ("input", "cache_read", "cache_write", "output", "reasoning"):
            setattr(self, k, getattr(self, k) + getattr(other, k))

    @property
    def total(self) -> int:
        return self.input + self.cache_read + self.cache_write + self.output


@dataclass
class Session:
    tool: str  # claude-code | codex
    id: str
    cwd: str
    log: str
    started: str = ""
    ended: str = ""
    title: str = ""
    app: str = ""  # where it ran, as the log says it: claude-vscode, claude-desktop, codex-tui...
    branch: str = ""
    models: list[str] = field(default_factory=list)
    permission_mode: str = ""  # e.g. bypassPermissions, or Codex "never / danger-full-access"
    prompts: list[Prompt] = field(default_factory=list)
    actions: list[Action] = field(default_factory=list)
    denials: list[Denial] = field(default_factory=list)
    tokens: Tokens = field(default_factory=Tokens)
    hours: dict[str, Tokens] = field(default_factory=dict)  # the same tokens by local hour and model: "2026-12-27T14 gpt-5"
    subagents: int = 0
    helper: bool = False  # a subagent's own log, with nothing the user typed
    continued: bool = False  # starts from the summary of an earlier chat
    notes: list[str] = field(default_factory=list)  # what the reader could not read

    def spend(self, at: str, t: Tokens, model: str = "") -> None:
        """Count one reply's tokens, in the hour it happened."""
        self.tokens.add(t)
        self.hours.setdefault(parse_ts(at).astimezone().strftime("%Y-%m-%dT%H ") + model, Tokens()).add(t)

    @property
    def files_changed(self) -> list[str]:
        return sorted({f for a in self.actions if a.kind == "edit" and a.ok for f in a.files})

    @property
    def commands(self) -> list[Action]:
        return [a for a in self.actions if a.kind == "command"]

    def empty(self) -> bool:
        return not (self.prompts or self.actions)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["files_changed"] = self.files_changed
        d["tokens"]["total"] = self.tokens.total
        return d
