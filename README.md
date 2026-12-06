# agent-guard

Fail-closed permission guard for AI coding agents. A `PreToolUse` hook that decides **allow / ask / deny** for every tool call. Pure Python standard library, zero dependencies, Python 3.10+.

Built for people wiring agents (Claude Code, Cursor, Antigravity, and any tool that can run a hook command and read a JSON decision) into real repositories.

- **Deny wins.** Any matching deny rule beats ask, ask beats allow.
- **Fail closed.** Missing policy, bad JSON, unknown policy fields, malformed or empty tool calls, unparsable shell, internal exceptions: all `deny`.
- **Blocks the common disasters:** `rm -rf` on root/home/system dirs, force-push, reading or exfiltrating SSH/cloud/env/private-key files, writes to locked directories, `curl | sh`.
- **Sees through** `;` `&&` `||` `|` `&`, newlines, `$(...)`, backticks, `( ... )`, `bash -c`, `eval`, `sudo`/`env`/`xargs` wrappers, case and whitespace tricks, `..` / `~` / `$HOME` / glob / brace paths, symlinks.

## Quickstart (30 seconds)

```console
$ git clone https://github.com/e4symp/agent-guard && cd agent-guard
$ python3 -m unittest                       # 62 tests, no installs needed
$ export PYTHONPATH=src
$ python3 -m agent_guard --policy examples/policy.json --bash "git status"
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "permissionDecisionReason": "agent-guard [explicit_allow]: all commands explicitly allowed"}}
$ python3 -m agent_guard --policy examples/policy.json --bash "git push origin main"
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "agent-guard [git_push]: git push needs approval"}}
$ python3 -m agent_guard --policy examples/policy.json --bash "git push --force"
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-guard [force_push]: force-push / remote ref deletion is blocked"}}
$ python3 -m agent_guard --policy examples/policy.json --bash "ls && rm -rf /"
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-guard [destructive_fs]: recursive delete of root/home/system directory"}}
$ python3 -m agent_guard --policy examples/policy.json --bash "cat .env"
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-guard [sensitive_path]: access to credential/secret path blocked"}}
$ python3 -m agent_guard --policy /nope.json --bash "ls"        # fail closed
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-guard [policy_invalid]: policy error: cannot read policy: FileNotFoundError"}}
```

Optional install: `pip install .` provides the `agent-guard` command. Tests also run with `pytest`.

## Hook protocol

Command: `agent-guard --policy POLICY.json` (or set `AGENT_GUARD_POLICY`). Reads **one JSON object on stdin**, writes **one JSON object on stdout**.

Input (Claude Code `PreToolUse` shape; `{"toolCall": {"name": ..., "input": ...}}` is accepted too):

```json
{"tool_name": "Bash", "tool_input": {"command": "git push --force"}, "cwd": "/path/to/project"}
```

Output:

```json
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-guard [force_push]: ..."}}
```

`permissionDecision` is `allow`, `ask` (human confirmation) or `deny`. Exit code is `0` for every delivered decision; `2` if the hook itself crashed or got bad arguments (the output is still a `deny`, and exit 2 blocks in hosts that treat it so).

Tool handling:

| Tool names (case-insensitive) | Treatment |
|---|---|
| `Bash`, `shell`, `run_command`, `terminal`, ... | full command analysis, every segment must pass |
| `Read`, `Glob`, `Grep`, `ls`, `view`, ... | path checked against sensitive paths |
| `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, ... | sensitive paths **and** read-only locks |
| anything else | all string arguments scanned for sensitive paths, then `allow_tools` / `default_action` |

Claude Code `settings.json` example (needs `pip install .` so `agent-guard` is on `PATH`; otherwise use `\"command\": \"PYTHONPATH=/abs/path/agent-guard/src python3 -m agent_guard --policy /abs/path/policy.json\"`; hooks usually do not inherit your shell's `PYTHONPATH`):

```json
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [
  {"type": "command", "command": "agent-guard --policy /abs/path/policy.json"}]}]}}
```

## Policy

JSON, strict: unknown fields are an error. See [`examples/policy.json`](examples/policy.json).

```json
{
  "version": 1,
  "default_action": "deny",
  "allow_tools": ["Read", "Glob", "Grep", "Write", "Edit"],
  "allow_commands": ["ls", "cat", "git", "python3", "pytest"],
  "ask_commands": ["^git\\s+commit\\b"],
  "deny_commands": ["\\bnpm\\s+publish\\b"],
  "sensitive_paths": ["~/Library/Keychains", "*.tfstate"],
  "read_only_paths": ["./LICENSE", "./.github"]
}
```

| Field | Meaning |
|---|---|
| `default_action` | `deny` (default), `ask` or `allow` for anything not explicitly allowed |
| `allow_tools` / `allow_commands` | explicit allow-lists (command names matched case-insensitively by basename) |
| `deny_commands` / `ask_commands` | regexes (case-insensitive) matched per normalised command segment |
| `sensitive_paths` | extra paths/globs: no read, no write (added to the built-ins) |
| `read_only_paths` | paths/globs readable but not writable by tools, redirects, `rm`/`mv`/`cp`/`tee`/`sed -i`/... |

Built-in rules (always on, cannot be disabled by policy):

- **Deny:** recursive delete of `/`, home, or system dirs; `mkfs`/`fdisk`/`diskutil erase`; `dd of=/dev/...`; fork bomb; shutdown; `git push` with `--force`/`-f`/`--force-with-lease`/`+ref`/`:ref`/`--delete`; any access to `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.gnupg`, `.env` / `.env.*` (not `.example`), `*.pem`, `*.key`, `id_rsa*` and friends (not `*.pub`), `.netrc`, `.npmrc`, `/etc/shadow`; piping into a shell; unresolvable command names (`$X ...`); writes to read-only paths; the policy file itself is always read-only.
- **Ask:** other `git push`, `git reset --hard`, `git clean -f`, recursive `rm`, `sudo`, `ssh`/`scp`/`nc`, `curl` uploads, inline `python -c`/`node -e`, environment dumps, sourcing scripts.

### Common pitfalls

- **Use absolute policy paths in hooks.** A relative `--policy` resolves against the host's working directory, which is often not your project. A missing policy is a `deny` for every call (`policy_invalid`), so a wrong path blocks everything rather than allowing it.
- **Relative `sensitive_paths` / `read_only_paths` (e.g. `./LICENSE`) resolve against the tool call's `cwd`** (the `cwd` field of the payload, else the hook process's directory). Use absolute or `~/` paths for locks that must hold regardless of where the agent runs.
- **`--bash` is a dry run.** It evaluates one command and prints the decision; it never executes anything. Exit code `0` does not mean "allowed": read `permissionDecision` in the output.
- **Test your policy before trusting it:** run a few `--bash` probes (an allowed command, an `ask` one, `rm -rf ~`) and confirm each decision.

## Threat model

Assumed: an agent that is well-meaning but can be steered by prompt injection or its own mistakes into running a destructive or credential-leaking command through the tools your host exposes. The guard is a **deterministic gate in front of those tool calls**, evaluated before execution.

Defended: accidental or injected destructive commands, history loss via force-push, secret reads and exfiltration through common tools, and the usual shell-syntax evasions listed above.

## Non-goals

- **Not a sandbox.** It does not contain a process. Use containers/VMs/OS permissions for real isolation.
- **No semantic analysis of arbitrary code.** `python script.py`, `make`, `npm run x`, or a script the agent just wrote can do anything. Inline interpreter code is only pattern-checked; scripts are not read.
- **No network policy**, no URL allow-listing, no DLP on file contents.
- **Heuristic shell parsing.** It targets bash/zsh syntax and fails closed on what it cannot parse, but values produced at runtime (`$(...)` output used as a path, `find -exec`, `xargs` input) cannot be known statically. Prefer `default_action: deny` with a short `allow_commands` list.
- Only covers tool calls routed through the hook. Anything that bypasses the host's hook system is out of scope.

## Develop

```console
python3 -m unittest -v
python3 -m pytest -q
```

MIT licensed.
