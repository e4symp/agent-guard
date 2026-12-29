# Changelog

These are draft release notes. Neither entry asserts that a tag or release has been published.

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
