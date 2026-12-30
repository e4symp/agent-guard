# PreToolUse trust boundary

The host supplies one tool call, an absolute working directory and a protected policy. Treat every field of the call as untrusted. The host must block a missing decision, enforce `deny` and require human approval for `ask`. Protect the hook, interpreter, environment and policy from writes by the agent.

## Inputs and budgets

- Use UTF-8 JSON. A policy and a request each have a 1,000,000-byte limit. The hook reads at most one additional byte to detect overflow on binary streams. Text adapters count encoded bytes.
- The decoder rejects duplicate keys, invalid numbers and malformed input. Validation covers keys, values and unused metadata. Each tree permits 32 container levels, 10,000 values including containers and 640 decimal digits per integer. Decoded strings including keys share a 1,000,000-byte UTF-8 budget. NUL and unpaired surrogates are rejected.
- Byte limits apply before JSON decoding. Tree limits apply after decoding. Decoder recursion errors fail closed. The Python API checks the decoded tree. A caller supplying an existing dictionary must reject duplicate keys during its own decoding.
- Use one flat call or one nested `toolCall` or `tool_call`. Supply a single tool name and input alias. Omit `cwd` to inherit the hook directory. A supplied `cwd` must be absolute and consistent across layers. File reads and writes need a nonblank path. The `paths` field accepts a nonempty list of nonblank strings. Search tools can use an implicit working directory.

## Shell and path assumptions

The tokenizer recognizes a limited shell grammar. It handles quoted fragments, escapes, comments, pipes, redirects, groups and substitutions. Each nested scope has its own quotes and inherits applicable pipe input. Unquoted ASCII digits immediately before a redirect can identify a file descriptor. Spaces and tabs separate words. A newline can separate commands. Ambiguous whitespace, carriage returns, empty command segments, here documents and complex parameter operators fail closed. Use LF line endings.

Command strings allow 20,000 characters, eight levels of grouping and 200 segments per parse. Recursive analysis of shell command strings also has an eight-level limit. Path words allow 4,096 characters, 64 brace alternatives and 200 matches per glob. These limits do not bound filesystem latency or the runtime of policy regular expressions.

Use a reliable absolute `HOME`. The guard considers literal and expanded spellings of `~`, `$HOME` and `${HOME}`. Named users and directory stacks are unsupported. Explicit home assignments, unresolved file operands and dynamic Git subcommands can now be denied even under a permissive default. Quoted data resembling an expansion can receive conservative denials because path checks see words after quote removal.

Sensitive and read-only comparisons use NFC and case folding, including on case-sensitive volumes. This can protect more spellings than the filesystem considers identical. With `restrict_to_cwd`, the physical operand must remain under the resolved working directory. A different case or Unicode spelling of the root requires filesystem evidence that both directories are the same object. A missing leaf is permitted inside the boundary. Symlinks are resolved before interpreting a following `..`.

## Residual risk

The host should run tools with least privilege and OS-level isolation. A permitted program can perform arbitrary I/O. Aliases, shell options, dynamic expansion, hard links, changes after inspection and actions spanning multiple calls remain outside the guarantee. Glob inspection can enumerate directories. Use a trusted local filesystem, review policy expressions and enforce a host timeout. Scan scripts and dependencies separately and filter tool output before exposing it to a model.
