# Changelog

These are draft release notes. No entry asserts that a tag or release has been published.

## [0.3.0] - 2026-12-30

### Snapshot

- **Commit:** `762e328` (`main`)
- **Tests:** `217/217` offline unit tests (0 skips, no network or live agent required)
- **Codebase:** `1,740` lines across 9 modules in `src/agent_guard/`
- **Dependencies:** `0` third-party runtime packages (Python `>=3.10` standard library only)
- **License:** MIT

### Added

- Native multi-host wire support via `--format {claude,antigravity,auto}` (and `$AGENT_GUARD_FORMAT`), defaulting to `claude`.
- **`antigravity` mode:** emits strict `protojson` (`{"decision": "allow|ask|deny", "reason": "..."}`) and exits `0` on JSON denials—including `policy_invalid`, `malformed_request`, and `usage_error`—to stay fail-closed under Antigravity's hook runner.
- **`auto` mode:** selects `antigravity` when the payload includes camelCase `toolCall` alongside `stepIdx` or `conversationId`, and `claude` otherwise.
- Built-in support for capitalized `Path` (`toolCall.args.Path`), OpenAI Codex `exec_command`, and bounded `apply_patch` header inspection (`Add File`, `Update File`, `Delete File`, `Move to`, and unified `--- ` / `+++ ` headers, excluding hunk text from the `4,096`-char path limit).
- `--check-policy` linter to validate policy JSON schema, report shadowed `ask_commands` under `default_action: "deny"`, and emit a structured summary (`exit 0` on valid policy, `2` on `PolicyError`).
- [`docs/INTEGRATION_GUIDES.md`](docs/INTEGRATION_GUIDES.md) with copy-paste configurations, verification commands, and `[reason_code]` troubleshooting for Claude Code, Google Antigravity, and OpenAI Codex.
- Updated [`README.md`](README.md) with the 30-second zero-install verification flow, multi-host tool matrix, and 17 hardened boundary invariants.

### Security and containment

- Block executable Git config overrides (`git -c core.fsmonitor=...`, `core.pager`, `core.sshCommand`, `alias.*`, `filter.*`, `protocol.*`, `credential.*helper`, `diff.*.textconv`, `include*`, etc.), `--exec-path`, and `--config-env`.
- Under `restrict_to_cwd: true`, enforce physical containment on directory-switching flags (`git -C`, `--git-dir`, `--work-tree`, `make -C`, `--directory`, `-f`/`--file`/`--makefile`), runner script targets (`python*`, `node`, `pytest`), and `apply_patch` file headers.
- Auto-lock the resolved `--policy` file path against recognized write commands, file-write tools, and `apply_patch`.

### Parser, path, and JSON hardening (`da9cb05`)

- Parse each shell group with its own quoting and comment state. Preserve pipeline input through substitutions and distinguish quoted digits from file descriptor prefixes. Reject ambiguous separators, unsupported parameter expressions and unresolved Git subcommands.
- Check both literal and expanded home paths. Reject unresolved file variables, unsupported home references and explicit changes to `HOME`. Bound brace expansion before allocating more alternatives.
- Compare protected names using Unicode normalization and case folding. Require physical containment for scoped file access, with directory identity checks for case aliases. Handle literal brackets in the working directory when applying relative glob rules.
- Bound JSON reads, validate UTF-8 and inspect the complete object including metadata. Reject ambiguous tool fields, malformed file paths, non-finite numbers and excessive nesting.

### Upgrade notes

The policy schema remains at version `1`. Existing `allow_tools` and `allow_commands` remain unchanged, though workflows using `apply_patch`, `exec_command`, or Antigravity tool names (`read_file`, `write_file`, `edit_file`, etc.) under `default_action: "deny"` should add those names to `allow_tools`. Run `agent-guard --check-policy --policy <path>` after upgrading to check for invalid rules or shadowed `ask_commands`. Review [input limits and compatibility](THREAT_MODEL.md) before deployment.

## v0.2.0 — Supply-chain review and path hardening (draft)

### Added

- Require human review for on-demand package runners, including `npx`, `uvx` and `pipx run`, and for pip installs through direct, versioned and Python module entry points.
- Detect downloads followed by Skill or MCP script launches within one tool call, including nested shells. Deny untrusted combinations and staged Base64 or hex decoding followed by execution.
- Inspect explicit extension commands, literal argument arrays and script URLs while preserving the host tool's own authorization gate.
- Introduce `trusted_download_hosts` for exact HTTPS host exceptions. A matching origin can reduce a staged execution block to an approval request. It cannot authorize execution automatically.
- Add optional `restrict_to_cwd` checks for recognized filesystem operands. Enable them in the example policy.
- Add offline adversarial tests and document the boundary between pre-execution decisions, static inspection, isolation and output redaction.

### Fixed

- Preserve pipeline input through multiline commands, groups and launcher wrappers. Check process substitutions and redirections before quote removal.
- Reject duplicate JSON keys, ambiguous command fields and nonstandard JSON numbers.
- Resolve symlinks before parent traversal. Evaluate globs against the tool's working directory and deny unresolved paths or exhausted inspection limits.
- Support source-tree test discovery with `python3 -B -m unittest discover -s tests -v`. CLI subprocess tests also suppress bytecode writes.

### Upgrade notes

The policy schema stays at version `1`. The new host list defaults to empty and `restrict_to_cwd` defaults to `false`. Upgrade the hook first because older versions reject unknown fields. Review newly blocked shell forms, download prompts and the example policy before deployment. Package pins continue to require review. There is no persistent download history between calls.

## v0.1.0 — Initial permission guard (draft)

- Introduce a standard-library Python 3.10+ `PreToolUse` hook and the `agent-guard` CLI.
- Validate JSON policies and tool calls, apply explicit allow lists and regex rules, and choose the most restrictive decision across command segments.
- Block common destructive filesystem operations, force pushes, credential-path access, protected writes and direct pipes to a shell.
- Provide a sample policy, hook configuration, dry-run examples and 62 dependency-free unit tests.
