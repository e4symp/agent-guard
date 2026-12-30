# agent-guard

A fail-closed `PreToolUse` hook for AI coding agents. It returns **allow**, **ask** or **deny** before a tool runs. Python 3.10+, standard library only, MIT licensed.

- **Deny wins** over ask, and ask wins over allow. Every command in a chain must pass.
- **Fail closed** on missing or invalid policies, malformed calls, parse errors and internal failures.
- **Review the supply chain** before an agent runs a package, installs a VCS dependency or launches a downloaded Skill or MCP server.
- **Protect local files** with sensitive-path rules, read-only locks and an optional working-directory boundary.

## Quickstart

From the [repository](https://github.com/e4symp/agent-guard) root, run the tests and evaluate commands without installing anything.

```console
$ python3 -B -m unittest discover -s tests -v
$ export PYTHONPATH=src
$ python3 -B -m agent_guard --policy examples/policy.json --bash 'git status'
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow", "permissionDecisionReason": "agent-guard [explicit_allow]: all commands explicitly allowed"}}
$ python3 -B -m agent_guard --policy examples/policy.json --bash 'uvx demo'
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "agent-guard [package_runner]: on-demand package execution needs approval"}}
$ python3 -B -m agent_guard --policy examples/policy.json --bash 'curl https://source.test/setup | sh'
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-guard [pipe_to_shell]: piping data into a shell or interpreter"}}
```

`--bash` only inspects the quoted string. **It never executes the command.** Read `permissionDecision` even when the process exits successfully. An optional `python3 -m pip install .` provides the `agent-guard` console command.

## Hook protocol

Run `agent-guard --policy POLICY.json` or set `AGENT_GUARD_POLICY`. Supply one JSON object on stdin. The hook also accepts `{"toolCall":{"name":"Bash","input":{"command":"git status"}}}`.

```json
{"tool_name":"Bash","tool_input":{"command":"git push --force"},"cwd":"/work/project"}
```

The hook writes one JSON decision on stdout.

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"agent-guard [force_push]: force-push / remote ref deletion is blocked"}}
```

A delivered decision exits with code `0`. Bad arguments or a last-resort failure exit with `2` and attempt to emit a deny. Configure the host to block missing or malformed output and require a human for `ask`.

| Tool names, case-insensitive | Checks |
|---|---|
| `Bash`, `shell`, `run_command`, `terminal` and aliases | Parse command segments, wrappers, redirections and nested shell commands |
| `Read`, `Glob`, `Grep`, `ls`, `view` and aliases | Check recognized path fields and supported glob patterns |
| `Write`, `Edit`, `MultiEdit`, `NotebookEdit` and aliases | Also enforce read-only locks and require a path |
| `Skill`, `MCP`, `skill__…` and `mcp__…` | Keep the tool permission check and inspect explicit commands and script URLs |
| Other tools | Inspect string arguments for sensitive paths and apply tool policy |

For extensions, supply one of `command`, `cmd` or `CommandLine`. A single executable may also have an `args` array of literal strings. The guard checks `script_url` on these extensions and `url` on the `Skill` and `MCP` loaders themselves. Ordinary web URLs on general MCP tools keep their usual tool policy. Host-specific fields require an adapter.

Example Claude Code `settings.json` for an installed command on `PATH`. Replace the policy placeholder with an absolute path you control.

```json
{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[
  {"type":"command","command":"agent-guard --policy /path/to/policy.json"}]}]}}
```

For a source checkout, use `PYTHONPATH=/path/to/agent-guard/src python3 -B -m agent_guard --policy /path/to/policy.json` as the hook command. Set it explicitly since hooks may run outside your interactive shell. Keep the hook and policy outside agent-writable directories.

## Policy

Start with [the example policy](examples/policy.json). Version `1` uses strict JSON fields. Duplicate keys, unknown policy fields, malformed regular expressions and invalid host names invalidate the policy. Upgrade the hook before deploying policies with new fields.

| Field | Meaning |
|---|---|
| `default_action` | `deny` by default. Other choices are `ask` and `allow` |
| `allow_tools` / `allow_commands` | Explicit tool names and executable basenames, matched case-insensitively |
| `deny_commands` / `ask_commands` | Case-insensitive regexes on each normalized command, after wrapper removal |
| `trusted_download_hosts` | Exact DNS names eligible for **review** of a staged download and launch. Empty by default |
| `sensitive_paths` | Additional paths or globs to block for reads and writes |
| `read_only_paths` | Paths or globs protected against recognized writes. The loaded policy also locks itself |
| `restrict_to_cwd` | Limit recognized file operands to the supplied working directory. Defaults to `false` for existing policies. The example enables it |

Allow lists never turn off built-in checks. With `default_action` set to `deny`, an unlisted command still gets denied even when another rule asks for review. The example lists `npx` and `uvx` so the built-in approval gate is reachable. It explicitly denies `npx -y`, `npx --yes` and Python commands containing Git-over-HTTP(S) references.

### Supply-chain decisions

| Input to the hook | Built-in decision before stricter policy rules |
|---|---|
| `curl … \| sh`, `wget … \| env bash -lc …`, `base64 -d \| sh`, `xxd -r -p \| python3` | **Deny** piped interpreter input, including shell launch through `xargs` |
| `bash <(curl …)`, `source <(…)`, `eval "$(…)"` | **Deny** process substitution, redirected interpreter input and substituted code |
| `npx -y demo`, `npm exec`, `uvx demo`, `uv tool run`, `pipx run demo` | **Ask** even with a version pin. A pin alone provides no provenance check |
| `python3 -m pip install git+https://source.test/demo`, `uv pip install …` | **Ask** for VCS installs and other recognized pip installs, including requirements files |
| `curl`, `wget` or `git clone` alone | **Ask** for source and destination review |
| `curl … -o skill.sh && bash skill.sh`, `git clone … && python3 repo/server.py` | **Deny** an untrusted download combined with a recognized launch in one request |
| `deno run https://source.test/server.ts` | **Deny** an untrusted remote script. A matching trusted origin still needs approval |
| `base64 -d data > run && ./run` | **Deny** decoding combined with a launch in one request |

To make a reviewed source eligible for `ask`, set `"trusted_download_hosts": ["downloads.example.test"]`. The comparison uses one literal HTTPS authority, case-insensitively. Subdomains, user information, ports, redirects requested with `curl -L`, multiple URLs and ambiguous options get no exception. Only simple fetch forms qualify, such as `curl -fsS -o run https://downloads.example.test/run`. A matching name never overrides a pipe block, a file lock or the default deny. Host matching does not verify the server, redirects, package contents or signatures.

Other built-ins deny destructive root, home and system-directory operations, disk formatting, forced Git pushes, remote ref deletion and access to common credentials. These include SSH and cloud configuration, private keys, `.env` files and `/etc/shadow`. Public templates such as `.env.example` remain readable. Ordinary pushes, destructive history changes, privilege escalation, network uploads and inline interpreter code require review.

### Paths and shell syntax

- Supply a trustworthy absolute `cwd`. When omitted it defaults to the hook process directory. Relative policy paths such as `./LICENSE` resolve against that directory. Use absolute or `~/` locks for rules that must follow the same file across working directories.
- Both lexical and symlink-resolved paths are checked. A symlink is resolved **before** a following `..`. Globs use the tool's working directory. Exceeding inspection limits fails closed.
- `restrict_to_cwd` covers recognized file-tool fields, redirects, common reader operands such as `cat` and `cp`, and recognized write destinations including `curl -o` and `wget -O`. It cannot confine arbitrary program I/O.
- The tokenizer handles quoted words, shell separators, groups, substitutions and common launchers such as `env`, `sudo`, `xargs`, `bash -lc`, `sh -c` and `eval`. Unsupported forms such as here documents, `env -S` and directory changes in a command chain are denied.

## Threat Model & Non-Goals

See [THREAT_MODEL.md](THREAT_MODEL.md) for the accepted input shapes, parser limits, path comparisons and compatibility notes.

Assume an agent can be steered by prompt injection, an untrusted Skill or a mistaken instruction. The host must route calls through this **pre-execution gate**, protect its configuration, honor the result and show the full request to the reviewer.

- **Static scanning is complementary.** Scan repositories, dependencies, Skills and MCP implementations for malicious code. This hook inspects the visible invocation without opening scripts, resolving packages or fetching URLs.
- **Redact output separately.** A process can expose credentials on stderr after approval. Use a dedicated output filter for that risk, including cases such as [GHSA-wmqp-mjqx-wrvr](https://github.com/advisories/GHSA-wmqp-mjqx-wrvr). The hook neither captures nor sanitizes child output.
- **Enforce isolation at the OS level.** A permitted script, build, interpreter or plugin can perform arbitrary actions. Use least privilege, filesystem controls, sandboxing and network restrictions. Files and symlinks can change after inspection.
- **Parsing is conservative and stateless.** A fetch and a launch anywhere in one request may be unrelated and still trigger a block. Separate tool calls share no history. Runtime expansion, executable identity, shell aliases, custom tool semantics and actions outside the hook remain outside its guarantees.

## Develop

Run `python3 -B -m unittest discover -s tests -v` from the checkout. The suite needs no install, network, third-party test runner or live account. Commands in tests are inert hook input. See [CHANGELOG.md](CHANGELOG.md) for draft release notes.

[MIT license](LICENSE).
