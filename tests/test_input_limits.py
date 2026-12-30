"""Only inert tool calls and in-memory streams. Exercise the real decision API."""
import io
import json
import unittest
from unittest import mock

from tests import ROOT

from agent_guard import PolicyError, decide, decide_safe, from_dict, load
from agent_guard.hook import main
from agent_guard.policy import strict_json

EXAMPLE = ROOT / "examples" / "policy.json"
OPEN = from_dict({"default_action": "allow"})
CWD = "/Users/demo/project"
CALL = {"tool_name": "Bash", "tool_input": {"command": "git status"}, "cwd": CWD}
WIRE = json.dumps(CALL).encode("utf-8")


class TestInputLimits(unittest.TestCase):
    def hook(self, stream, expected="deny", code="malformed_request"):
        out = io.StringIO()
        rc = main(["--policy", str(EXAMPLE)], stdin=stream, stdout=out)
        response = json.loads(out.getvalue())["hookSpecificOutput"]
        self.assertEqual((rc, response["permissionDecision"]), (0, expected))
        self.assertIn(f"[{code}]", response["permissionDecisionReason"])

    def malformed(self, payload):
        result = decide_safe(payload, OPEN)
        self.assertEqual((result.action, result.code), ("deny", "malformed_request"))

    def test_wire_byte_limit_and_single_bounded_read(self):
        full = WIRE.ljust(1_000_000)
        self.hook(io.BytesIO(full), "allow", "explicit_allow")
        stream = io.BytesIO(full + b" " * 100)
        self.hook(stream)
        self.assertEqual(stream.tell(), 1_000_001)

    def test_text_stream_counts_encoded_bytes(self):
        body = json.dumps({**CALL, "note": "界" * 340_000}, ensure_ascii=False)
        self.assertLess(len(body), 1_000_000)
        self.hook(io.StringIO(body))

    def test_utf8_required_even_with_permissive_stdin(self):
        bad = WIRE[:-1] + b', "note": "\xff"}'
        for body in (bad, WIRE.decode().encode("utf-16"), WIRE.decode().encode("utf-32")):
            with self.subTest(size=len(body)):
                self.hook(io.BytesIO(body))
        self.hook(io.TextIOWrapper(io.BytesIO(bad), encoding="utf-8", errors="surrogateescape"))

    def test_empty_trailing_and_duplicate_json(self):
        for body in (b"", b" \t", WIRE + WIRE, WIRE[:-1] + b', "cwd": null}'):
            with self.subTest(size=len(body)):
                self.hook(io.BytesIO(body))

    def test_unpaired_surrogates_and_nul_in_keys_or_values(self):
        for bad in ("\ud800", "\udcff", "\x00"):
            for extra in ({bad: 0}, {"note": bad}):
                obj = {**CALL, **extra}
                self.malformed(obj)
                self.hook(io.StringIO(json.dumps(obj)))
        self.hook(io.StringIO(json.dumps({**CALL, "note": "🧪"})), "allow", "explicit_allow")

    def test_number_overflow_and_nonstandard_constants(self):
        for number in ("1e999", "-1e999", "NaN", "Infinity", "-Infinity", "1" * 641):
            with self.subTest(prefix=number[:8]):
                self.hook(io.BytesIO(WIRE[:-1] + b', "n": ' + number.encode() + b"}"))
        for n in (float("nan"), float("inf"), 10 ** 640):
            self.malformed({**CALL, "n": n})
        self.hook(io.StringIO(json.dumps({**CALL, "n": 10 ** 639})), "allow", "explicit_allow")

    def test_strict_json_is_also_safe_on_its_own(self):
        for token in ("1e999", '"\\ud800"', "[" * 33 + "]" * 33):
            with self.subTest(token=token), self.assertRaises(ValueError):
                strict_json(token)

    def test_container_depth_including_metadata_and_decoder_recursion(self):
        def payload(depth):
            return WIRE[:-1] + b', "note": ' + b"[" * (depth - 1) + b"]" * (depth - 1) + b"}"
        self.hook(io.BytesIO(payload(32)), "allow", "explicit_allow")
        self.hook(io.BytesIO(payload(33)))
        self.hook(io.BytesIO(payload(5_000)))
        self.malformed(json.loads(payload(33)))

    def test_value_count_including_containers(self):
        # The object, three top-level values, command and metadata array use six nodes.
        obj = {**CALL, "note": [None] * 9_994}
        self.assertEqual(decide(obj, OPEN).action, "allow")
        obj["note"].append(None)
        self.malformed(obj)
        self.hook(io.StringIO(json.dumps(obj)))

    def test_direct_api_rejects_non_json_and_excess_string_data(self):
        cycle = []
        cycle.append(cycle)
        for value in (cycle, b"text", object(), {1: "not a key"}, ["界" * 170_000] * 2):
            self.malformed({**CALL, "note": value})

    def test_ambiguous_tool_call_fields(self):
        for extra in ({"name": "Bash"}, {"tool": "Read"}, {"args": {}}, {"arguments": {}},
                      {"toolCall": CALL}, {"tool_call": CALL}, {"cwd": None}):
            self.malformed({**CALL, **extra})
        self.malformed({"toolCall": CALL, "tool_call": CALL})
        self.malformed({"toolCall": {**CALL, "tool_call": CALL}})
        self.malformed({"toolCall": CALL, "cwd": "/Users/demo/other"})

    def test_supported_aliases_and_single_working_directory(self):
        for obj in ({"tool_call": {"name": "sh", "arguments": {"cmd": "ls"}}, "cwd": CWD},
                    {"toolCall": CALL, "cwd": CWD}, {"tool": "terminal", "args": {"CommandLine": "pytest"}}):
            self.assertEqual(decide_safe(obj, OPEN).action, "allow")

    def test_file_tool_path_types(self):
        for name in ("Read", "Write"):
            for args in ({"content": "x"}, {"path": None}, {"path": {"name": "x"}},
                         {"file_path": " "}, {"paths": []}, {"paths": ["a", 1]},
                         {"path": "a", "file": False}):
                self.malformed({"tool_name": name, "tool_input": args, "cwd": CWD})
            obj = {"tool_name": name, "tool_input": {"paths": ["a", "b"]}, "cwd": CWD}
            self.assertEqual(decide_safe(obj, OPEN).action, "allow")

    def test_policy_validation_and_bounded_reads(self):
        with self.assertRaises(PolicyError):
            from_dict({"allow_tools": ["\udfff"]})
        for body in (b"[" * 5_000 + b"]" * 5_000, b"{}".ljust(1_000_010)):
            stream = io.BytesIO(body)
            with mock.patch.object(stream, "read", wraps=stream.read) as read:
                with mock.patch("pathlib.Path.open", return_value=stream), self.assertRaises(PolicyError):
                    load(EXAMPLE)
                read.assert_called_once_with(1_000_001)
