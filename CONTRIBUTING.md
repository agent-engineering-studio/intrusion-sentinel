# Contributing to Intrusion Sentinel

Thank you for helping. Intrusion Sentinel is a **defensive** toolkit: it reads the logs of a server's own security
programs and explains them to an AI agent. Contributions that make detection more accurate, the server safer or the
documentation clearer are welcome.

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md) and to [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

## Before you start

- **Security problems are not issues.** Report them privately: see [SECURITY.md](SECURITY.md).
- For a bug or an idea, open an [issue](https://github.com/agent-engineering-studio/intrusion-sentinel/issues/new/choose)
  first, so we can agree on the approach before you write code.
- Small fixes (typos, a clearer sentence, an obvious bug) can go straight to a pull request.
- A bigger change starts with a short specification in `specs/`: a new detection family, MCP tool, action, guardian or
  lab scenario, or a change to who decides what. [`CLAUDE.md`](CLAUDE.md) explains when and how; the principles every
  change respects are in the [constitution](.specify/memory/constitution.md).

## What you need

- [.NET SDK](https://dotnet.microsoft.com/download) as pinned in [`global.json`](global.json)
- Docker Desktop with at least 8 GB of memory, `make`, `git`: only for the attack lab
- Python 3: only for the lab's attack console (`lab/attacker`)

## Build and test

```bash
dotnet build IntrusionSentinel.slnx
dotnet test  IntrusionSentinel.slnx      # every pull request must keep the tests green
```

To see a change against real attacks, use the Docker lab:

```bash
make lab-up      # builds and starts lab-01, the attack console (http://localhost:8090) and the tunnel
make lab-down    # stops it; make lab-reset deletes its state
```

The lab attacks **only** `lab-01`, on internal Docker networks. Never point it at a system you are not authorised to
test (see [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)).

## How the code is organised

| Folder | What is in it |
|---|---|
| `src/IntrusionSentinel.Core` | Pure logic, no I/O: log parsers, attack catalogue, threat analysis, posture checks, fixes |
| `src/IntrusionSentinel.Server` | The server: REST API, MCP endpoint, authentication, log sources, the monitoring page |
| `tests/` | xUnit tests for the core and the scripts |
| `deploy/` | The install script, systemd unit, `xrc-*` commands, Docker image |
| `lab/` | The Docker lab: `lab-01`, the attack console, Metasploit, the tunnel |
| `docs/` | Guides |

## Guidelines

- **Read-only by default.** A fix is a proposal that a person decides on the server (`xrc-remediate`). An agent may ask
  for a few fixed actions on an attacker's address, and the riskier ones wait for a person (`xrc-actions`). Do not widen
  what an agent can do alone without a specification and a maintainer's approval.
- **Logs are untrusted input.** Attackers write them. Never let text from a log become an instruction to the agent;
  see *Protecting the AI agent* in the [README](README.md).
- **A test for every detection.** A new parser, rule or attack type comes with tests that use real log lines
  (anonymised, with documentation addresses from RFC 5737).
- **No secrets in the repository.** Keys and passwords belong in `lab/.env` or the server's own files, which git ignores.
- **Lab scenarios stay harmless and lab-only.** A new attack scenario targets `lab-01`, uses documentation
  addresses and harmless payloads, and must not run against an external server unless it is a web-layer scenario
  that respects `EXTERNAL_TARGETS`.
- Keep the style of the code around you; the build treats warnings as errors.
- **AI agents are welcome, inside the rules.** If an agent helps you, it follows [`CLAUDE.md`](CLAUDE.md) and
  [AI agents on this project](docs/ai-agents.md): sandboxed, lab-only, no exploits or offensive tools. You use your
  own account: nobody's Cyber Verification Program access extends to contributors. You remain
  responsible for every line you submit.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change, with tests.
3. Run `dotnet test`.
4. Open the pull request and fill in the template: what changes, why, and how you checked it.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`,
`chore:`…). They may be in English or Italian.

## Licence

Intrusion Sentinel is under the [Apache License 2.0](LICENSE). By submitting a contribution you agree that it is
licensed under the same terms (Apache-2.0, section 5), and you confirm that you have the right to submit it.
