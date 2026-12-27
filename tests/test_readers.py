"""Readers on synthetic logs. Real session logs never go in this repo."""

import json
import shutil
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone
from pathlib import Path

from receipts import claude_code, codex, dashboard, read_sessions, rules
from receipts.model import Action, Ref
from receipts.window import Window

FIX = Path(__file__).parent / "fixtures"
START = datetime(2026, 11, 5, tzinfo=timezone.utc)
DAY = Window(START, START + timedelta(days=1))


class ClaudeCodeReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        [cls.s] = claude_code.read_all(DAY, FIX / "claude")

    def test_meta(self):
        s = self.s
        self.assertEqual((s.title, s.cwd, s.branch), ("Fix login", "/Users/demo/proj", "feat"))
        self.assertEqual(s.permission_mode, "bypassPermissions")
        self.assertEqual(s.models, ["claude-test-1"])

    def test_prompts_skip_meta_and_other_days(self):
        self.assertEqual(
            [(p.kind, p.text) for p in self.s.prompts],
            [("typed", "fix the login bug"), ("slash", "/review high"), ("shell", "! ls")],
        )

    def test_actions(self):
        kinds = [(a.kind, a.detail, a.by_subagent) for a in self.s.actions]
        self.assertIn(("command", "git status", False), kinds)
        self.assertIn(("agent", "look around", False), kinds)
        self.assertIn(("read", "/Users/demo/proj/README.md", True), kinds)
        self.assertEqual(self.s.files_changed, ["/Users/demo/proj/app.py", "/Users/demo/proj/notes.md"])
        self.assertEqual(self.s.subagents, 1)

    def test_failed_command_is_not_a_denial(self):
        [a] = [a for a in self.s.actions if a.detail == "false"]
        self.assertFalse(a.ok)
        self.assertNotIn("false", [d.what for d in self.s.denials])

    def test_denials_with_proof(self):
        got = {d.what: d.source for d in self.s.denials}
        self.assertEqual(got, {"cat .env": "hook", "git push origin main": "user"})
        d = next(d for d in self.s.denials if d.what == "cat .env")
        line = Path(d.ref.file).read_text(encoding="utf-8").splitlines()[d.ref.line - 1]
        self.assertIn("SECURITY GUARD", line)

    def test_tokens_counted_once_per_message(self):
        # 6 API messages (m1 logged twice), each 10 in + 100 cache read + 20 cache write + 5 out
        t = self.s.tokens
        self.assertEqual((t.input, t.cache_read, t.cache_write, t.output), (60, 600, 120, 30))

    def test_powershell_tool_is_a_command(self):
        a = claude_code._action("PowerShell", {"command": "git status", "description": "See changes"}, "", None)
        self.assertEqual((a.kind, a.detail, a.shell, a.why), ("command", "git status", "powershell", "See changes"))
        self.assertEqual(claude_code._action("Bash", {"command": "ls"}, "", None).shell, "")

    def test_bad_line_noted(self):
        self.assertTrue(any("unreadable" in n for n in self.s.notes))


class ClaudeCodePrompts(unittest.TestCase):
    """What the user typed, without what the app writes around it."""

    def read(self, *messages):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "s.jsonl"
            log.write_text("".join(json.dumps({"type": "user", "timestamp": f"2026-11-05T10:{i:02d}:00Z", "cwd": "/p", **m}) + "\n"
                                   for i, m in enumerate(messages)), encoding="utf-8")
            return claude_code.read_session(log, DAY)

    def texts(self, *contents):
        return [p.text for p in self.read(*({"message": {"content": c}} for c in contents)).prompts]

    def test_tokens_count_in_the_hour_of_each_reply(self):
        reply = lambda i, at, n: {"type": "assistant", "timestamp": at, "message": {"id": i, "content": [], "usage": {"output_tokens": n}}}
        s = self.read({"message": {"content": "hi"}}, reply("m1", "2026-11-05T10:59:59Z", 5), reply("m1", "2026-11-05T11:00:01Z", 5),
                      reply("m2", "2026-11-05T13:00:00Z", 7))
        self.assertEqual((s.tokens.total, [t.total for t in s.hours.values()]), (12, [5, 7]))
        self.assertEqual([u[1] for u in dashboard.entry(s)["summary"]["use"]], [5, 7])

    def test_tokens_are_split_by_model(self):
        reply = lambda i, model, n: {"type": "assistant", "timestamp": "2026-11-05T11:00:00Z",
                                     "message": {"id": i, "model": model, "content": [], "usage": {"output_tokens": n}}}
        s = self.read({"message": {"content": "hi"}}, reply("m1", "opus", 5), reply("m2", "haiku", 7), reply("m3", "opus", 1), reply("m4", "<synthetic>", 0))
        self.assertEqual({u[3]: u[1] for u in dashboard.entry(s)["summary"]["use"]}, {"opus": 6, "haiku": 7, "": 0})

    def test_app_is_read_and_shown_as_logged(self):
        ask = {"message": {"content": "hi"}}
        for app in ("claude-vscode", "something-new"):
            s = self.read({"entrypoint": app, **ask}, ask)
            self.assertEqual(s.app, app)
            entry = dashboard.entry(s)
            self.assertEqual((entry["summary"]["app"], entry["detail"]["app"]), (app, app))
        self.assertEqual(self.read(ask).app, "")  # older logs don't say

    def test_app_notes_are_dropped_and_the_message_is_kept(self):
        note = "<ide_opened_file>The user opened a.py</ide_opened_file>"
        reminder = "<system-reminder>\nLinked sessions\n</system-reminder>"
        self.assertEqual(self.texts(note + "fix it", [{"type": "text", "text": note}, {"type": "text", "text": "merge it"}],
                                    reminder + "\n" + note + "both", "<ide_selection>x = 1</ide_selection>why?",
                                    f"{note}<command-name>/go</command-name>"),
                         ["fix it", "merge it", "both", "why?", "/go"])

    def test_nothing_typed_is_not_a_prompt(self):
        self.assertEqual(self.texts("<system-reminder>x</system-reminder>", "<system-reminder>never closed. merge it",
                                    "<system-reminder>x</system-reminder><side-sessions-event>done</side-sessions-event>"), [])

    def test_pasted_text_is_kept(self):
        self.assertEqual(self.texts('<pasted_content id="a1">\nRead the plan\n</pasted_content id="a1">'), ["Read the plan"])

    def test_slash_command_in_either_order(self):
        self.assertEqual(self.texts("<command-message>go</command-message><command-name>/go</command-name><command-args>now</command-args>"), ["/go now"])

    def test_summary_of_an_earlier_chat_is_not_a_prompt(self):
        summary = {"isCompactSummary": True, "message": {"content": "This session is being continued from a previous conversation"}}
        ask = {"message": {"content": "carry on"}}
        s = self.read(summary, ask)
        self.assertEqual(([p.text for p in s.prompts], s.continued), (["carry on"], True))
        self.assertEqual(dashboard._repeat_key(s), "")  # a long chat, not a scheduled run
        self.assertFalse(self.read(ask, summary).continued)
        self.assertTrue(dashboard._repeat_key(self.read(ask)))

    def test_a_chat_the_user_answered_is_not_a_scheduled_run(self):
        ask = {"message": {"content": "Read HANDOVER_3.md. Do not start until I say go."}}
        self.assertTrue(dashboard._repeat_key(self.read(ask)))
        self.assertEqual(dashboard._repeat_key(self.read(ask, {"message": {"content": "go"}})), "")

    def test_opening_message_from_another_session(self):
        rule = rules.parse("- Merge only when I ask `command: gh pr merge unless asked: merge`")
        merge = Action("2026-11-05T11:00:00Z", "command", "Bash", "gh pr merge 3", Ref("s", 9))
        for text, status in (("Background (from the session that started this one): merge it", "broken"), ("merge it", "kept")):
            s = self.read({"message": {"content": "<system-reminder>x</system-reminder>" + text}})
            s.actions.append(merge)
            self.assertEqual(rules.check(s, rule)[0].status, status, text)
            self.assertEqual(bool(dashboard._repeat_key(s)), status == "kept")


class CodexReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sessions = {s.id: s for s in codex.read_all(DAY, FIX / "codex")}
        cls.s = cls.sessions["cx1"]

    def test_meta(self):
        s = self.s
        self.assertEqual((s.cwd, s.models), ("/Users/demo/other", ["gpt-test"]))
        self.assertEqual(s.permission_mode, "approval never · sandbox danger-full-access")

    def test_prompt_and_commands(self):
        self.assertEqual([p.text for p in self.s.prompts], ["add a readme"])
        self.assertEqual([c.detail for c in self.s.commands], ["git push origin main", "npm test", "rm -rf build"])
        failed = next(c for c in self.s.commands if c.detail == "npm test")
        self.assertEqual((failed.ok, failed.error), (False, "exit 1: 1 failing"))

    def test_powershell_wrapper(self):
        exe = r"C:\Program Files\x\pwsh.exe"
        self.assertTrue(codex._runs_powershell([exe, "-Command", "git status"]))
        self.assertEqual(codex._command([exe, "-NoProfile", "-Command", "git status"]), "git status")
        self.assertFalse(codex._runs_powershell(["/bin/zsh", "-lc", "git status"]))

    def test_edits_tools_denials(self):
        self.assertEqual(self.s.files_changed, ["/Users/demo/other/README.md"])
        self.assertIn("github.create_pr", [a.name for a in self.s.actions])
        self.assertEqual([(d.what, d.reason) for d in self.s.denials], [("rm -rf build", "declined")])

    def test_tokens_dedup_and_cached_split(self):
        t = self.s.tokens
        self.assertEqual((t.input, t.cache_read, t.output, t.reasoning, t.total), (400, 1600, 100, 40, 2100))

    def test_unknown_and_old_format_are_noted_not_guessed(self):
        self.assertTrue(any("BrandNewThing" in n for n in self.s.notes))
        old = next(s for s in self.sessions.values() if s.id.endswith("old"))
        self.assertTrue(old.empty())
        self.assertTrue(any("older Codex log format" in n for n in old.notes))

    def test_forked_session_keeps_its_own_id(self):
        # A forked session's log also carries its parent's session_meta further down.
        src = FIX / "codex" / "2026" / "11" / "05" / "rollout-2026-11-05T10-00-00-cx1.jsonl"
        parent = json.dumps({"timestamp": "2026-11-05T10:00:00.000Z", "type": "session_meta",
                             "payload": {"id": "parent", "cwd": "/Users/demo/other", "originator": "codex-tui"}})
        with tempfile.TemporaryDirectory() as tmp:
            day = Path(tmp) / "2026" / "11" / "05"
            day.mkdir(parents=True)
            own = src.read_text(encoding="utf-8").replace('"id": "cx1"', '"id": "cx1", "originator": "Codex Desktop"', 1)
            (day / src.name).write_text(own + parent + "\n", encoding="utf-8")
            ss = codex.read_all(DAY, Path(tmp))
        self.assertEqual([(s.id, s.app) for s in ss], [("cx1", "Codex Desktop")])


class CodexTokens(unittest.TestCase):
    """Tokens count when each reply happened, from the usage records or, in older logs, the running total."""

    def read(self, *lines, window=DAY, meta=None):
        head = {"timestamp": "2026-11-05T09:00:00Z", "type": "session_meta", "payload": {"id": "x", "cwd": "/p", **(meta or {})}}
        with tempfile.TemporaryDirectory() as tmp:
            day = Path(tmp) / "2026" / "11" / "05"
            day.mkdir(parents=True)
            (day / "rollout-x.jsonl").write_text("".join(json.dumps(x) + "\n" for x in (head, *lines)), encoding="utf-8")
            return codex.read_all(window, Path(tmp))

    def count(self, at, total, last):
        u = lambda n: {"input_tokens": n, "cached_input_tokens": 0, "output_tokens": 0, "total_tokens": n}
        return {"timestamp": at, "type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": u(total), "last_token_usage": u(last)}}}

    def test_running_total_counts_only_what_was_added(self):
        # Starts at 5000 from the session it continues; 5300 is logged twice; then it starts again.
        [s] = self.read(self.count("2026-11-05T10:00:00Z", 5000, 100), self.count("2026-11-05T11:00:00Z", 5300, 300),
                        self.count("2026-11-05T11:01:00Z", 5300, 300), self.count("2026-11-05T12:00:00Z", 50, 50))
        self.assertEqual(s.tokens.total, 450)
        self.assertEqual([t.total for t in s.hours.values()], [100, 300, 50])
        self.assertTrue(s.started)

    def test_only_the_window_is_counted(self):
        [s] = self.read(self.count("2026-11-04T10:00:00Z", 100, 100), self.count("2026-11-05T10:00:00Z", 150, 50))
        self.assertEqual(s.tokens.total, 50)

    def test_each_reply_counts_for_the_model_in_use(self):
        turn = lambda m: {"timestamp": "2026-11-05T10:00:00Z", "type": "turn_context", "payload": {"model": m}}
        [s] = self.read(turn("a"), self.count("2026-11-05T10:01:00Z", 10, 10), turn("b"), self.count("2026-11-05T10:02:00Z", 40, 30))
        self.assertEqual([(k.split(" ")[1], t.total) for k, t in s.hours.items()], [("a", 10), ("b", 30)])

    def test_usage_records_win(self):
        record = {"timestamp": "2026-11-05T10:00:00Z", "type": "token_usage_record", "payload": {"response_id": "r", "usage": {"input_tokens": 7}}}
        [s] = self.read(record, self.count("2026-11-05T10:00:00Z", 5000, 7), meta={"source": {"subagent": {"other": "guardian"}}})
        self.assertEqual((s.tokens.total, s.title), (7, "Subagent: guardian"))
        s.permission_mode = "approval never · sandbox read-only"
        row = dashboard.entry(s)["summary"]
        self.assertEqual((row["helper"], row["checksOff"]), (True, False))


def _compressed_copy(tmp: Path) -> Path:
    """The Codex fixtures again, with every log compressed in place the way Codex does it."""
    root = tmp / "codex"
    shutil.copytree(FIX / "codex", root)
    for p in list(root.rglob("*.jsonl")):
        p.with_name(p.name + ".zst").write_bytes(codex.zstd.compress(p.read_bytes()))
        p.unlink()
    return root


class CodexCompressed(unittest.TestCase):
    """Codex compresses older logs to rollout-*.jsonl.zst. They must not vanish."""

    @unittest.skipIf(codex.zstd is None, "needs Python 3.14 for compression.zstd")
    def test_compressed_log_reads_the_same_as_plain(self):
        plain = {s.id: s.to_dict() for s in codex.read_all(DAY, FIX / "codex")}
        self.assertTrue(plain)
        with tempfile.TemporaryDirectory() as tmp:
            packed = {s.id: s.to_dict() for s in codex.read_all(DAY, _compressed_copy(Path(tmp)))}
        for d in (*plain.values(), *packed.values()):
            d.pop("log")
            for x in (*d["prompts"], *d["actions"], *d["denials"]):
                x["ref"] = x["ref"] and x["ref"]["line"]
        self.assertEqual(packed, plain)

    @unittest.skipIf(codex.zstd is None, "needs Python 3.14 for compression.zstd")
    def test_plain_wins_when_both_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _compressed_copy(Path(tmp))
            shutil.copytree(FIX / "codex", root, dirs_exist_ok=True)
            logs = codex.find_logs(DAY, root)
        self.assertTrue(logs)
        self.assertEqual({p.suffix for p in logs}, {".jsonl"})

    def test_without_zstd_each_compressed_log_shows_a_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "codex" / "2026" / "11" / "05"
            root.mkdir(parents=True)
            (root / "rollout-x.jsonl.zst").write_bytes(b"not read")
            with mock.patch.object(codex, "zstd", None):
                ss = codex.read_all(DAY, Path(tmp) / "codex")
        self.assertEqual([s.id for s in ss], ["rollout-x"])
        self.assertIn(codex.ZST_NOTE, ss[0].notes)
        self.assertTrue(ss[0].started)


class BothTools(unittest.TestCase):
    def test_same_shape_sorted_by_start(self):
        ss = read_sessions(DAY, claude_root=FIX / "claude", codex_root=FIX / "codex")
        self.assertEqual([s.tool for s in ss if not s.empty()], ["claude-code", "codex"])
        for s in ss:
            d = s.to_dict()
            self.assertTrue({"prompts", "actions", "denials", "tokens", "files_changed"} <= set(d))

    def test_nothing_outside_the_window(self):
        later = Window(START + timedelta(days=1), START + timedelta(days=2))
        ss = read_sessions(later, claude_root=FIX / "claude", codex_root=FIX / "codex")
        self.assertEqual(ss, [])


if __name__ == "__main__":
    unittest.main()
