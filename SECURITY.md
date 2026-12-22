# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub:
**[Report a vulnerability](https://github.com/agent-engineering-studio/xrcopilotlab-intrusion-mcp/security/advisories/new)**
(the *Security* tab of this repository → *Report a vulnerability*).

Please include:

- what is affected (component, file, version or commit);
- how to reproduce it, ideally against the Docker lab (`make lab-up`), never against a third party's system;
- what an attacker could do with it;
- whether it is already public or reported elsewhere.

What happens next:

| When | What |
|---|---|
| Within 5 working days | We confirm receipt and tell you who is handling it |
| Within 30 days | We assess it, agree a fix and a disclosure date with you |
| At disclosure | A GitHub security advisory, with credit to you unless you prefer otherwise |

If the problem is in code that comes unchanged from the upstream project
([hevolusinnovation/xrcopilotlab-intrusion-mcp](https://github.com/hevolusinnovation/xrcopilotlab-intrusion-mcp)),
we forward it to the upstream maintainers in confidence, with your permission.

Problems in the third-party programs the installer adds (fail2ban, CrowdSec, Suricata, Falco, ModSecurity, WireGuard,
nginx…) belong to those projects: please report them to them directly.

## Supported versions

Only the latest commit of the `main` branch receives security fixes.

## Scope

In scope:

- the toolkit's server (`src/`): the REST API, the MCP endpoint, API-key authentication and roles, the parsers of the
  guardians' logs, the prompt-injection defences, the monitoring page;
- the install and remediation scripts (`deploy/`);
- the attack lab (`lab/`), including any way to make the attack console reach a host it should not reach
  (see [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)).

Out of scope:

- findings that need an attacker who already has root on the monitored server;
- denial-of-service through volume, and social engineering;
- the lab's deliberately weak settings (password SSH login on `lab-01`, the test user and its password): they are the
  bait the lab is built around, and never part of a customer installation.

## Safe harbour

Research done in good faith, within this policy and on systems you own or are authorised to test, will not lead to any
complaint from us. Do not access or change other people's data, do not degrade services, and give us reasonable time
to fix the problem before you disclose it.
