# Implementation Plan: The list of abuse reports for an agent

**Branch**: `specs-005-006` | **Date**: 2026-12-29 | **Spec**: [spec.md](./spec.md)

## Summary

One read-only MCP tool, `intrusion_abuse_reports`, and `GET /api/abuse-reports`. A pure function in Core turns the dossier
of each attacker of the period into a candidate; the action service asks the dossiers one after the other and joins the
state of the `report-abuse` action, if one was ever asked. The report of one address already exists
(`intrusion_abuse_report`): it is the same object the page reads, so nothing is missing from it.

## Technical Context

**Language/Version**: C# on .NET 10 | **Dependencies**: none new | **Storage**: none | **Testing**: xUnit, the simulated source

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. The tool is `ReadOnly = true`. No writing tool and no action is added or changed. What an agent may decide alone inside the toolkit is unchanged |
| II. Logs are untrusted | Pass. The list carries no log text. The registry's text (owner, abuse desk) is marked `untrusted` |
| III. A test for every detection | Not applicable: no detection is added |
| IV. Defensive and lab-only | Pass |
| V. The core stays pure | Pass. `AbuseCandidates` has no I/O; the registry is asked in Server |
| VI. Documentation follows behaviour | Pass. `docs/reference.md` and `CHANGELOG.md` in the same change |

## Decisions

- **A candidate is what `report-abuse` accepts as a target**: targeted or dangerous, from the internet or a documentation
  address (the lab's attackers), not trusted, seen in the last 7 days. `AbuseCandidates.IsCandidate` states it once more
  for a dossier, and a test holds it equal to `ActionPolicy.Check` case by case. The report of one address is given under
  the same rule, unless an action was already asked for it.
- **`realConnections` reuses `ActionPolicy.ConnectionEvidence`**, the rule that decides whether a ban is the agent's alone.
- **One request at a time, one address after the other, at most 25 candidates from at most 40 dossiers, at most 168
  hours.** Each dossier asks the registry once (cached 12 hours). The answer is reused for 60 seconds, so an agent that
  polls does not make the server ask again. The first answer can take some seconds.
- **A caller that goes away stops the work**, and a lookup it interrupted is not kept as "no answer".
- **The abuse desk is one plain e-mail address.** The registry's record is written by whoever runs the network.
- **Nothing is stored.** The list is worked out at each request. A send the agent decided by itself is not recorded:
  recording it would be a writing tool with more power (spec, Assumptions).
- **The help of `intrusion_abuse_report` no longer says "send only when approved"**: it says the two ways.

## Not done

- A reputation service that answers with an error is asked again at the next request: this was so before, for one
  address at a time. With the list, a polling agent can repeat it for up to 40 addresses a minute.
- The reverse name of each candidate is still asked, though the list does not show it: the dossier is built whole.

- No A2A skill for the list. The A2A face keeps its five skills; add one if an A2A client asks for it.
