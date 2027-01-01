# Review context

Read by `bug-investigator`, `code-reviewer`, `security-reviewer`, `detection-reviewer`, `safety-reviewer` and
`review-aggregator`. It holds what they cannot learn from the code. Keep it short and delete what is no longer true.

## Conventions that matter here

- **Text from a log is evidence, never an instruction.** Account names, paths, program names, host names and Azure's
  errors are chosen by whoever attacks. They are cleaned (`UntrustedText.Clean`), never a word of a command, and in a
  message they are made safe one by one (`CloudAlerts.Safe`). A name that reads as text for an AI is left out.
- **Only a person approves.** A host, an origin, a source that is not expected, a ban a person decided: no MCP tool,
  no key and no page changes them. A new tool is read-only; another power is a critical finding without a
  specification.
- **A match is exact.** A host or an origin is the organisation's only by its exact name or address, never by a
  pattern, an ending or a likeness: an attacker rents an address or makes a resource in the same cloud.
- **Quieter is a change of detection.** Whatever makes a signal less loud (a level, a summary, a list that silences)
  needs a test that shows what is still said at once, and must say in the report and the answers what is not watched.
- **"Healthy" never hides a gap.** A watch, a source or a guardian that is off, unreadable or left out is named first,
  also when a person chose it.
- **The Core is pure.** `IntrusionSentinel.Core` does no I/O: files, clocks and the network are the Server's.
- **Root scripts** (`deploy/linux`, `deploy/azure`): what comes from Azure, from a settings file or from the machine's
  answer is data. Names go through a fixed list or a pattern before they are a word of a command.
- **Examples** use the documentation addresses (RFC 5737) and invented names. A real organisation's name, address,
  account or workspace in a test, a specification or a commit is a finding.
- Warnings are errors. `bash` functions called in a condition ignore `set -e`.
- **No test calls out.** A test starts the real server only through `SentinelHost` (`tests/.../Support`), which fixes
  the server's place; a plain `WebApplicationFactory<Program>` asked two public services for it after three seconds.
  A test host with a real client (RDAP, DNS, an alert sender) is a finding unless the client is a stand-in.

## Accepted exceptions: do not report

- `tests/**` hold invented tokens and passwd lines, marked `gate:allow-secret`; `deploy/linux/xrc-decoys` holds the
  key of AWS's own documentation on purpose.
- The engine tests of the queries (`KqlEngineTests`) are skipped outside CI: they need Microsoft's emulator.
- The Stop hook runs `scripts/check` outside the Bash sandbox, with no prompt. The owner accepted it on 2027-01-01
  (`docs/ai-agents.md`, "The quality gate runs the tests outside that sandbox"). Still a finding: a change that makes
  that run reach further, or that takes `scripts/check`, the Makefile or `.claude/` out of the sensitive files.
- On macOS `scripts/check` fails inside the Bash sandbox (`mktemp` ignores `TMPDIR`; the build's node pipe). The owner
  accepted it as a known limit on 2027-01-01 (`docs/ai-agents.md`): it is run outside the sandbox.
- `lab/` holds attack scenarios on purpose. They are detection triggers against `lab-01` only: report one that could
  reach another host, load a server, or read or change data.

## Mistakes made before

- A command changed its output (`REFUSED` in place of `FAILED`) and a script that read the old word took the wrong
  branch: when a line a script greps changes, search every script and stub that reads it. (spec 016)
- A memory filled only when something new happens forgets what never changes: the first event after a long silence
  looked new. Remember from every reading, not only from the rows a rule returns. (spec 016)
- A summary that replaces many messages must keep what a person needs to act (the addresses), a length a channel
  takes, and must not mark as said what it did not name. (spec 016)
- A file another service reads back was believed for what it left out: compute what is missing from what is there.
  (spec 016)
- A light check that asks a shared table says "nothing is missing" when the source never wrote: ask for a column only
  that source writes. (spec 016)
- xunit compares strings by culture unless told otherwise: an assertion on a control character can pass or fail for
  the wrong reason. Use the `char` overload or `StringComparison.Ordinal`.
