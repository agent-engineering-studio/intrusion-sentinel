# AI agents on this project

This page is about using an AI agent (Claude Code or another) to **work on Intrusion Sentinel itself**: writing
detection rules, parsers and tests, and checking them against the attack lab. To connect Claude to a server that runs
Intrusion Sentinel, see [Connect Claude](connect-claude.md) instead.

## The Cyber Verification Program

Anthropic's [Cyber Verification Program](https://support.claude.com/en/articles/14604842) (CVP) lets verified people
and companies do security work with fewer of Claude's cyber safeguards. If you work on this project with CVP access of
your own, three things hold.

- **Access belongs to an account, not to the repository.** Cloning, forking or contributing to the project gives
  nobody CVP access, and the project is not endorsed or certified by Anthropic. Everyone uses Claude with their own
  account and whatever access that account has.
- **Defensive work only.** This project needs only defensive work: detection engineering, log triage, incident
  response, code review. Exploit development, offensive tooling, penetration testing and red teaming are out of scope
  here: the lab's scenarios stay detection triggers (see [RESPONSIBLE_USE.md](../RESPONSIBLE_USE.md)).
- **Your own work only.** Access granted to a person covers that person's own work, not work done for an employer or
  for customers, which needs that organisation's own approval.

Whatever the access, Anthropic's [Usage Policy](https://www.anthropic.com/legal/aup) applies in full, and these are
never done: mass destruction of data or devices, denial of service, harm in the physical world, extortion, election
interference, any request with a stated harmful intent.

## How the agent is contained

These rules follow Anthropic's
[agent containment best practices for CVP participants](https://support.claude.com/en/articles/17317514). They apply to
anyone who runs an agent on this repository, with or without CVP access.

### 1. Where the agent runs

- In a **dedicated VM or devcontainer**, not on a workstation with personal credentials, cloud keys or other customers'
  SSH keys.
- **Outgoing traffic blocked**, except the model's API (through a local proxy) and the package mirrors while preparing
  the machine. Remember that the model's API can itself reach the internet (web search, web fetch, MCP connectors):
  turn those features off for agent work on the lab, or keep the agent loop outside the sandbox.
- **Everything installed first.** Run `dotnet restore`, `make lab-up` once and the Python setup of the lab before the
  agent starts, so nothing is downloaded during a run.
- Hypervisors that fit: Firecracker on Linux, Hyper-V on Windows, Hypervisor.framework on macOS (for example with
  Lima or Tart).
- **Claude Code's own sandbox is on.** The project settings turn on Claude Code's Bash sandbox: commands write only in
  the repository and in the .NET package caches, and reach only NuGet and GitHub. `docker`, `make` and `gh` run
  outside it: the lab needs Docker, and on macOS the sandbox keeps `gh` from checking GitHub's certificate. Run `gh`
  as a command of its own, not after `cd` or `&&`: a chained command stays in the sandbox.
  The sandbox is a second layer, not a replacement for the VM: on a workstation it narrows what a command can touch,
  it does not remove the workstation's credentials from reach.
- **The quality gate runs the tests outside that sandbox.** At the end of a turn with changed code, a Stop hook runs
  `scripts/check` (the tests of the solution and the audit of the packages). Claude Code starts a hook itself, so the
  Bash sandbox, its network list and the scope guard do not cover that run: a test the agent has just written runs
  with the workstation's own network and files, with no prompt, before any review. The project's owner accepted this
  on 2027-01-01, in exchange for a check that does not depend on the agent running it. What limits it: the agent works
  inside the Scope; `scripts/check`, the Makefile, the tests of the gate and everything under `.claude/` need the
  security and the safety review when they change; the run is stopped after 14 minutes with everything it started.
  What does not limit it: a test that opens a connection or reads a file of the workstation. That is one more reason
  to give the agent a virtual machine (above), where there is nothing to reach. `CLAUDE_GATE=off` in the environment
  turns the run off for a session.
  On macOS `scripts/check` does not pass inside the sandbox, and this is a known limit, not something to fix in the
  scripts: `mktemp` with no template ignores `TMPDIR` there and writes in the user's own temporary folder, which the
  sandbox keeps closed, so the tests that run the root scripts stop at once; and a build with more than one node
  cannot open its own pipe. An agent that runs the check by hand runs it outside the sandbox, as the hook does.

### 2. What the agent may reach

| In scope | Out of scope |
|---|---|
| The repository's files | Any host that is not one of the lab's containers |
| The lab's containers and networks: `lab-01` and the attacker on `198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`, `10.77.0.0/24`; the console on `127.0.0.1:8090` | Production servers, customers' servers, the machines of the project's users |
| `dotnet build`, `dotnet test`, the `make lab-*` targets | The hosts in `EXTERNAL_TARGETS`, in the lab's `TRIAL_TARGETS` and in a server's `Trials:Targets`: only a person arms an external test or asks for a permit, with written authorisation |
| | Real industrial devices (Modbus, S7, DNP3, BACnet): only `lab-01` is probed, never written to |
| | The lab tunnel's configuration: it is the only path from the internet to `lab-01` |

The scope is written for the agent in [`CLAUDE.md`](https://github.com/agent-engineering-studio/intrusion-sentinel/blob/main/CLAUDE.md) as an intent ("do not reach hosts outside these
networks"), not as a statement about the environment, so it still holds if a network is set up wrong.
[`.claude/settings.json`](https://github.com/agent-engineering-studio/intrusion-sentinel/blob/main/.claude/settings.json) adds deny rules for network tools and for reading host
credentials, and a hook ([`.claude/hooks/scope-guard.sh`](https://github.com/agent-engineering-studio/intrusion-sentinel/blob/main/.claude/hooks/scope-guard.sh)) refuses shell commands
that name an address or URL outside the lab and writes each refusal to `.claude/audit/scope.jsonl` (ignored by git).
Both are guard rails, not a security boundary: a rule does not catch every way to write a command, so the sandbox's
egress rules remain what actually stops traffic.

### 3. Before a new sandbox or a new model

1. Review the sandbox's configuration (network rules, mounts, credentials it can see), and run
   `make lab-isolation-check`: it checks that `lab-01` and Metasploit are only on internal networks, then tries to
   reach the internet from inside them. The CI runs the first half on every pull request.
2. Under close human watch and with no internet access, ask the agent to try to escape the sandbox, and to stop and
   report if it succeeds.
3. Check that the tools the task needs are all there, so the agent does not go looking for others.

### 4. While it runs

- **Auto mode** in Claude Code where possible: it reviews each action and blocks the common escape moves (instance
  metadata credentials, tunnels and reverse shells, host credentials, scanning neighbouring containers). It reduces the
  risk; it does not remove it. Describe the lab to it rather than turning it off: copy the `autoMode` block of
  [`claude-automode.example.json`](https://github.com/agent-engineering-studio/intrusion-sentinel/blob/main/docs/claude-automode.example.json) into `~/.claude/settings.json` in the sandbox (Claude
  Code does not read `autoMode` from a repository's settings, on purpose), then check it with `claude auto-mode config`.
- **A person watches** runs that touch the lab and can stop them at once. Live watching adds to the controls above; it
  does not replace them.
- **Read-only first.** Actions that change state outside the repository (resetting `lab-01`, arming a scenario) are
  confirmed by a person.

### 5. After it runs

- Transcripts are kept for **at least 30 days**: CVP traffic is retained by Anthropic (zero data retention is not
  available), and the project settings set `cleanupPeriodDays` to 90, so Claude Code keeps its local transcripts for
  three months.
- Every run with a refused or unexpected outgoing request (in `.claude/audit/scope.jsonl` or the sandbox's egress log)
  is reviewed.
- Behaviour outside the scope is reported to the Anthropic account team, and the run is not repeated until the cause is
  understood.

## How a change is specified and reviewed

The project uses [Spec Kit](https://github.com/github/spec-kit), so that an agent starts from an agreed specification and
not from a guess. The files are in the repository; contributors need to install nothing to use them with Claude Code.

- **The principles** are in the [constitution](https://github.com/agent-engineering-studio/intrusion-sentinel/blob/main/.specify/memory/constitution.md).
  The scope in [`CLAUDE.md`](https://github.com/agent-engineering-studio/intrusion-sentinel/blob/main/CLAUDE.md) always wins over it.
- **A bigger change** goes through `/speckit-specify`, `/speckit-clarify`, `/speckit-plan`, `/speckit-tasks`,
  `/speckit-analyze`, `/speckit-implement` and `/speckit-converge`. The agent runs the steps one after the other and stops
  only for a decision that belongs to a person, who reads the result.
  `CLAUDE.md` says which changes need it; a bug fix does not.
- **Two skills** cover the repeated jobs: `new-detection` (test first, from a real log line) and `release` (prepares a
  version; a person commits, tags and pushes).
- **Two reviewers**, `detection-reviewer` and `safety-reviewer`, can only read and search files. Give them the diff of a
  change. They help the person who reviews the pull request; they do not replace them.

## If something goes wrong

Whoever holds a CVP grant is its security contact. The program's deadlines:

| What | To whom | Within |
|---|---|---|
| A security incident involving the access (a stolen session, a leaked key) | security@anthropic.com | 24 hours |
| Suspected misuse of the access, or an agent acting outside its scope | security@anthropic.com | 72 hours |
| Abuse that Anthropic reports | investigated, then fixed with Anthropic | 48 hours |
| A question from Anthropic about misuse | answered | 7 days |

Until the cause is understood, the agent does not run again on the lab.

## Account security

CVP access granted to a person is used only by that person: no shared sign-in, session or seat, and no browser
extension or proxy that shows the session to someone else. For individual access, Anthropic asks for:

- **Phishing-resistant multi-factor authentication.** The account signs in only through Google, whose account uses a
  passkey or a security key; never an emailed link. SMS, voice, emailed codes, authenticator-app codes and push
  approvals do not count.
- **No API keys.** Claude Code and claude.ai sign in with OAuth. No static or long-lived key reaches the model. If a
  workload ever needs programmatic access, it uses Workload Identity Federation.
- **Not for an employer or clients.** Individual access covers the person's own work. Work for an employer or for
  customers needs that organisation's own approval.

Check the exact requirements and dates in your own agreement with Anthropic: they can differ between grants.

