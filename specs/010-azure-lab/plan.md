# Implementation Plan: The application on Azure, tested from the lab

**Branch**: `010-azure-lab` | **Date**: 2026-12-30 | **Spec**: [spec.md](./spec.md)

## Summary

An administrator of the watching server signs in to its page with Microsoft Entra ID and asks there for a **permit**:
a short record, kept by the server, that names them, one application under test and an expiry. The lab's console takes
the permit's code, and asks the watching server, before arming and before every trial, whether it still holds. The
console then sends fixed requests to the application: three hand-written scenarios, a scanner (Nuclei) with a check set
kept in the repository, and a web-firewall tester (GoTestWAF) with fixed families. After the wait for Azure's logs it
reads the watch's own report and gives one outcome for each expected signal.

## Technical Context

**Language/Version**: C# on .NET 10 (the server), Python 3 (the lab's console), the page's own JavaScript |
**Dependencies**: two binaries added to the attacker's image at fixed versions, checked by hash: Nuclei and GoTestWAF.
None new in the server | **Storage**: the permits, one file on the watching server; the trials, one file in a volume of
the attacker | **Testing**: xUnit for the permits and their route; the console's own tests for the limits, the check
sets and the comparison, with stored answers; every scenario run against `lab-01` | **Platform**: the lab on a person's
machine, the watching server on Azure | **Constraints**: at most 10 requests a second and 2000 for a trial on staging,
2 and 300 on production; nothing to a host outside the list; no trial without a permit that holds

**Depends on**: [specification 005](../005-entra-page-sign-in/spec.md), on main since 2026-12-30 (pull request 15). This plan uses its
`IMachineRoles.IsAdministratorAsync(objectId, fresh, ct)` and its page session, and adds no second way to know who an
administrator is.

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass, with one thing to approve. No MCP tool changes. The server gets one new route that writes: it stores a permit. It changes nothing on the host and blocks nobody. It is asked only from the page's session of an administrator who signed in with Entra |
| II. Logs are untrusted | Pass. What the application answers and what the two tools print is carried as untrusted text, cut and cleaned; the report holds counts, families and addresses of requests, never a payload |
| III. A test for every detection | No detection is added. If a trial shows a rule that misses, that is a separate change with its own test |
| IV. Defensive and lab-only | **Does not pass as written.** The principle allows outside the lab only "the external web tests that RESPONSIBLE_USE.md allows", armed by a person. This feature adds two third-party tools and production. The principle and that page are amended first, in a pull request of their own, as the constitution's quality gates ask (spec FR-005); until a person merges it, nothing of this plan may be used outside `lab-01` |
| V. The core stays pure | Pass. The permit's rules (who, which host, how long) are pure in Core; the file and the call to Azure are in Server |
| VI. Documentation follows behaviour | Pass. `RESPONSIBLE_USE.md`, `CLAUDE.md`, the constitution, `docs/lab.md`, `docs/ai-agents.md`, `docs/reference.md`, `CHANGELOG.md` |

## Decisions

- **The permit is made on the watching server, not in the lab** ([research R1](research.md)). The page's session is a
  cookie in a browser and no token is given to another program, so the console cannot sign a person in by itself. The
  person signs in where they already do, the server checks the role with `fresh: true`, and writes who asked, for which
  application and until when. The console only shows a code.
- **The list of applications that may be tested is on the watching server** (`Trials:Targets`, each with its host,
  whether it is production, and the name of the watch that reads it). A permit is refused for a host that is not there.
  The lab has a list of its own for these hosts, `TRIAL_TARGETS` (not `EXTERNAL_TARGETS`: a host of a trial is never
  armed the older way, without a permit and without the sender's limits), and a trial needs the host in both: the server says who and what, the lab's
  owner says that this lab may send.
- **Only the Entra sign-in gives a permit.** With the password sign-in "administrator" is an account of kind admin, not
  the Azure role: the route refuses it.
- **The console asks again before every trial**, with the watching server's API key and the code. The server checks the
  role again, at most once a minute for a person. No answer, or any answer but "holds": the trial does not start, and a
  running one stops at its next request.
- **A permit lasts at most 60 minutes on staging and 30 on production**, and for production only inside the window the
  operator declared, which the server keeps with it.
- **What the check is worth, said plainly.** The lab runs on the operator's own machine: a person who changes the
  console's code can skip its check. The permit does not stop that person. It stops a mistake and a colleague who is
  not an administrator, and it leaves on the watching server a record, written by the server, of who asked to test what
  and when, next to the watch's own messages.
- **The limits are in the code of the console, not in its settings** (FR-010): one sender for every scenario counts the
  requests and spaces them. The two tools are started with their own limit set to the same values, and are stopped when
  the count the console sees on the wire reaches the limit ([research R3](research.md)).
- **The check sets are files in the repository** (`lab/attacker/checks/`), one for staging and one for production, with
  the tools' versions. The scanner's own templates are copied into the image at build, at a fixed commit, and it is
  started with updates off and with no outside callback service. The production set is a subset of staging's.
- **The mark is one header and the client's name** (`X-Intrusion-Sentinel-Trial: <trial id>`, and a fixed user agent).
  The watch does not read it.
- **The comparison reads `GET /api/cloud` of the watch named in the permit** and looks for a signal of the expected
  rule, in the trial's time, whose subject or details hold the address the trial left from. The console learns that
  address by asking the watching server which address it saw the permit's last check come from
  ([research R4](research.md)).
- **The report is the console's, and a file.** The MCP tool of FR-018 is the existing `intrusion_lab_test_report` when
  specification 002 is in the code; it is not today, so in this plan the report is read in the console and kept as
  `trials.jsonl`. Giving it to an agent through the toolkit is left as a task that waits for 002, and said in the
  documents.

## Order of work

1. The amendment's text (constitution IV, `RESPONSIBLE_USE.md`, `CLAUDE.md`), for a person to read first.
2. In the lab only, against `lab-01`: the sender with its limits, the mark, the stop, the three scenarios, the two tools
   with their check sets, the trials' file. An agent may run all of this.
3. On the server: the targets, the permit, its two routes, the page's button.
4. The console's arming by permit, and the comparison with `/api/cloud`. Tried in the lab with `lab-01` as its own
   watching server and a permit made with the lab's sign-in.
5. A person, on staging: the first trials. Then production.

## Not done, and said

- The six rules a web request cannot cause are not tested.
- Whether the application's web firewall bans the lab's address after a first trial is not known: the outcome
  `not judged` covers it, and the first trials on staging will say.
- The flags of the two tools named in [research](research.md) are read from their documents as remembered, not yet
  run: the first task that adds each tool confirms them on the pinned version before anything else is built on them.
- An agent never ran, and will not run, a trial outside `lab-01`. Step 5 is a person's.
