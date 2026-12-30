"""Offline boundary checks. Every command is data for the guard."""
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from tests import ROOT

from agent_guard import decide_safe, from_dict, load
from agent_guard.shellparse import MAX_DEPTH, MAX_LEN, MAX_SEGMENTS, ParseError, parse

HOME = "/Users/demo"
CWD = "/Users/demo/project"
OPEN = from_dict({"default_action": "allow"})
EXAMPLE = ROOT / "examples" / "policy.json"
DEVELOPMENT = {
    "git": ("git status", "git status --short", "git diff --stat", "git log -1", "git branch --list"),
    "pytest": ("pytest", "pytest -q", "pytest tests/", "pytest -k 'unit or smoke'", "pytest -x -vv"),
    "ls": ("ls", "ls -la", "ls .", "ls src tests", "ls 'build output'"),
    "python3": ("python3 main.py", "python3 -B scripts/check.py", "python3 -m unittest",
                "python3 scripts/report.py --dry-run", "python3 'tools/file name.py'"),
    "node": ("node main.js", "node tools/check.mjs", "node --test", "node --check index.js",
             "node scripts/build.js --mode development"),
}


def evaluate(command, policy=OPEN):
    return decide_safe({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": CWD}, policy)


class TestDevelopmentCommands(unittest.TestCase):
    def test_explicit_development_policy(self):
        policy = load(EXAMPLE)
        policy = replace(policy, allow_commands=policy.allow_commands | {"node"})
        for commands in DEVELOPMENT.values():
            for cmd in commands:
                with self.subTest(cmd=cmd):
                    self.assertEqual(evaluate(cmd, policy).action, "allow")

    def test_example_keeps_its_own_allow_list(self):
        policy = load(EXAMPLE)
        for family, commands in DEVELOPMENT.items():
            for cmd in commands:
                with self.subTest(cmd=cmd):
                    expected = "deny" if family == "node" else "allow"
                    self.assertEqual(evaluate(cmd, policy).action, expected)


class TestShellSyntax(unittest.TestCase):
    def check(self, *commands, code="parse_error"):
        for cmd in commands:
            with self.subTest(cmd=cmd[:80]):
                d = evaluate(cmd)
                self.assertEqual((d.action, d.code), ("deny", code))

    def test_concatenation_escapes_and_empty_words(self):
        segment, = parse("g'i'\"t\"\tsta\\\ntus '' a\\ b \\| \"a\\qb\"")
        self.assertEqual(segment.words, ["git", "status", "", "a b", "|", "a\\qb"])
        self.assertFalse(segment.piped)

    def test_only_unquoted_ascii_digits_are_descriptor_prefixes(self):
        for token in ("'2'", '2""', "\\2", "٢"):
            with self.subTest(token=token):
                segment, = parse(f"echo {token}>result")
                self.assertEqual(segment.words, ["echo", "٢" if token == "٢" else "2"])
                self.assertEqual(segment.redirects, [(">", "result")])
        self.assertEqual(parse("echo 2>result")[0].words, ["echo"])

    def test_ambiguous_spacing_and_controls(self):
        for sep in ("\r", "\v", "\f", "\x1b", "\x7f", "\u00a0", "\u2028"):
            self.check("git" + sep + "status")
        self.assertEqual(parse("echo 'a\u00a0b'")[0].words, ["echo", "a\u00a0b"])

    def test_empty_segments_and_incomplete_groups(self):
        self.check("; ls", "ls;; echo", "& ls", "ls & ; echo", "ls | # empty\n",
                   "{ echo ok }", "}", "echo $(ls && )")
        self.assertEqual(evaluate("ls;\n\n echo ok &").action, "allow")

    def test_comments_and_quotes_are_scoped_to_the_innermost_group(self):
        segments = parse('echo "$(echo "$(echo ")")")"')
        expected = [["echo", ")"], ["echo", "$(...)"], ["echo", "$(...)"]]
        self.assertEqual([s.words for s in segments], expected)
        self.assertEqual([s.words for s in parse("(echo ok # )\n ls)")], [["echo", "ok"], ["ls"]])
        self.assertEqual(evaluate("{ echo '}'; echo ok; }").action, "allow")

    def test_pipeline_context_reaches_substitutions(self):
        self.check("echo data | echo $(python3)", "echo data | echo `node`",
                   'echo data | (echo "$(env python3)")', code="pipe_to_shell")
        self.assertEqual(evaluate("echo data | echo '$(python3)'").action, "allow")
        self.assertEqual(evaluate("echo data | echo ok; echo $(python3)").action, "allow")

    def test_redirected_descriptor_input_is_blocked(self):
        self.check("python3 <&3", "node 0<&4", code="redirect_to_shell")
        self.assertEqual(evaluate("node main.js 2>&1").action, "allow")

    def test_parameter_syntax_and_dynamic_dispatch(self):
        self.check("echo ${}", "echo ${v:-fallback}", "echo ${bad name}", "echo ${1}",
                   "git $ACTION", 'git status && git "${ACTION}"')
        self.assertEqual(parse('echo "$v" ' + "'$text' " + r"\$x")[0].words, ["echo", "$v", "$text", "$x"])

    def test_length_depth_and_segment_limits(self):
        self.assertEqual(len(parse("a" * MAX_LEN)), 1)
        self.assertEqual(len(parse("(" * MAX_DEPTH + "ls" + ")" * MAX_DEPTH)), 1)
        self.assertEqual(len(parse("ls;" * MAX_SEGMENTS)), MAX_SEGMENTS)
        for cmd in ("a" * (MAX_LEN + 1), "(" * (MAX_DEPTH + 1) + "ls" + ")" * (MAX_DEPTH + 1),
                    "ls;" * MAX_SEGMENTS + "ls", "echo " + "$(ls)" * MAX_SEGMENTS):
            with self.assertRaises(ParseError):
                parse(cmd)
            self.check(cmd)


class TestPathSemantics(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"HOME": HOME})
        env.start()
        self.addCleanup(env.stop)
        self.policy = from_dict({"default_action": "allow", "sensitive_paths": ["./Résumé", "*.localdata"],
                                 "read_only_paths": ["./Café", "~/locked", "./~/literal", "./[$]HOME/literal"]})

    def tool(self, path, *, name="Read", cwd=CWD, policy=None):
        return decide_safe({"tool_name": name, "tool_input": {"path": str(path)}, "cwd": str(cwd)},
                           policy or self.policy)

    def test_private_and_locked_path_equivalence(self):
        for path in ("RÉSUMÉ/child", "re\u0301sume\u0301/child", "dir/../re\u0301sume\u0301"):
            self.assertEqual(self.tool(path).code, "sensitive_path")
        self.assertEqual(self.tool("CAFE\u0301/new", name="Write").code, "read_only_path")
        self.assertEqual(self.tool("cafe/new", name="Write").action, "allow")

    def test_home_and_literal_spellings_are_both_checked(self):
        for path in ("~/locked/new", "$HOME/locked/new", "${HOME}/locked/new", "~/literal", "$HOME/literal"):
            with self.subTest(path=path):
                self.assertEqual(self.tool(path, name="Write").code, "read_only_path")
        self.assertEqual(evaluate("echo ok > '~/literal'", self.policy).code, "read_only_path")
        self.assertEqual(self.tool("~/public/new", name="Write").action, "allow")

    def test_unresolvable_home_never_looks_up_accounts(self):
        with mock.patch("os.path.expanduser", side_effect=lambda path: path) as lookup:
            for path in ("~demo/file", "~+/file", "~-/file", "~1/file"):
                self.assertEqual(self.tool(path, policy=OPEN).code, "parse_error")
            lookup.assert_not_called()
        for home in ("", "relative"):
            with mock.patch.dict(os.environ, {"HOME": home}):
                self.assertEqual(self.tool("~/file", policy=OPEN).code, "parse_error")

    def test_home_reassignment_and_unresolved_file_operands(self):
        for cmd in ("HOME=other cat ~/file", "env HOME=other ls", "export HOME=other; ls", "unset HOME",
                    "cat $INPUT", 'cat "${INPUT}"', "cat $HOME_SUFFIX"):
            with self.subTest(cmd=cmd):
                self.assertEqual(evaluate(cmd).code, "parse_error")
        self.assertEqual(self.tool("$INPUT").code, "parse_error")
        self.assertEqual(evaluate("echo $LABEL").action, "allow")

    def test_home_case_in_destructive_rule(self):
        self.assertEqual(evaluate("rm -r /Users/DEMO").code, "destructive_fs")

    def test_literal_cwd_in_glob_policy(self):
        self.assertEqual(self.tool("data.localdata", cwd=CWD + "[1]").code, "sensitive_path")

    def test_brace_expansion_is_bounded_before_recursion(self):
        self.assertEqual(self.tool("{a,b}" * 6, policy=OPEN).action, "allow")
        for path in ("{a,b}" * 7, "{,}" * 1_100):
            self.assertEqual(evaluate("cat " + path).code, "parse_error")

    def test_physical_root_must_match_the_physical_operand(self):
        strict = from_dict({"default_action": "allow", "restrict_to_cwd": True})
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            base = Path(tmp)
            (base / "project").mkdir()
            (base / "other" / "child").mkdir(parents=True)
            (base / "project" / "link").symlink_to("../other/child", target_is_directory=True)
            cwd = base / "project" / "link" / ".."
            self.assertEqual(self.tool(base / "project" / "file", cwd=cwd, policy=strict).code, "path_escape")
            self.assertEqual(self.tool("file", cwd=cwd, policy=strict).action, "allow")

    def test_case_changes_require_actual_directory_identity(self):
        strict = from_dict({"default_action": "allow", "restrict_to_cwd": True})
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            cwd = Path(tmp) / "Project"
            alias = Path(tmp) / "PROJECT"
            cwd.mkdir()
            if not alias.exists():
                alias.mkdir()
            expected = "allow" if alias.samefile(cwd) else "deny"
            self.assertEqual(self.tool(alias / "new", cwd=cwd, policy=strict).action, expected)
            with mock.patch("os.path.samefile", return_value=False):
                self.assertEqual(self.tool(alias / "new", cwd=cwd, policy=strict).code, "path_escape")
