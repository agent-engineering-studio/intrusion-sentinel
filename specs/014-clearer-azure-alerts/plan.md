# Implementation Plan: Fewer and clearer messages for a database login from a new origin

**Branch**: `014-clearer-azure-alerts` | **Date**: 2026-12-31 | **Spec**: [spec.md](./spec.md)

## Summary

The rule `new-sql-login` keeps one signal for each account, address and server, as today. What changes is what a
signal is worth and how it is said. The question to the workspace also says whether the same account used the address's
network in the days before; a person can name origins as the organisation's own. A login from a known origin is a
signal of low weight that no message says and the report keeps. The message has one line for each account, and no
message of any rule has two lines alike.

## Technical Context

**Language/Version**: C# on .NET 10; KQL for the one question | **Dependencies**: none new | **Storage**: the watch's
own settings file (`Azure__KnownSqlOrigins__N`), the state file as today | **Testing**: xUnit; Microsoft's KQL parser
reads the question (`KqlAnalysisTests`); Microsoft's engine runs it only in the workflow "Azure queries" |
**Constraints**: with nothing approved, a network the account never used is as loud as before

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool is added and none writes. The approved origins are changed only by `azure origins`, a command a person runs as root on the machine |
| II. Logs are untrusted | Pass. Account, program and server names go through the same cleaning as before, each by itself; an address from a log is compared, never put in a question. The question's only new values are two fixed numbers |
| III. A test for every detection | Pass. The rule's new outcome has tests with invented rows in the documented columns and RFC 5737 addresses; the question has a case for Microsoft's engine |
| IV. Defensive and lab-only | Pass. The watch reads; nothing is sent to anyone but the alert channel a person set |
| V. The core stays pure | Pass. `SqlOrigins`, the rule and the message are in Core; the settings file and the command are in Server |
| VI. Documentation follows behaviour | Pass. `docs/azure/connect.md`, `docs/reference.md`, `CHANGELOG.md` |

For a person to approve: this feature makes the watch **quieter** in one case, a new address in a network the same
account used before. That is the owner's answer of 2026-12-31.

## Decisions

1. **The signal stays as it is**: one for each account, address and server, with the same key. The state of a watch
   that is running needs no change, and a signal said before the upgrade is not said again.
2. **"The same network"** is the /24 around an IPv4 address and the /64 around an IPv6 one (`SqlOrigins`), asked of
   the workspace by account: `format_ipv4_mask`, `parse_ipv6_mask`, a join on account and network. An address that is
   not one, or an IPv4 address written inside an IPv6 one, has no network and is never known. A network is the
   account's own only when the account first used it at least 7 days before the known period ends and on two days or
   more: otherwise the first login of someone who took an account would make the addresses beside it silent a day
   later. For the same reason a signal that was found as a new origin never becomes `same-network` in the state.
3. **The question orders the unknown first**, then cuts: with many known logins a cut answer loses those.
4. **A known origin** is the detail `known` (`same-network`, `approved`) and severity Low. `approved` wins when both
   hold; `firstUse` marks an approved address that the account never came from.
5. **A signal with `known` is never due for a message** (`CloudAlerts.Due`). It is in the report with its severity.
6. **An approved origin** is an exact address or a network no wider than /16 (IPv4) or /48 (IPv6), also written as a
   message shows it. Never a name, never a pattern. One that cannot be read stops the start, by its number, and
   approves nothing.
7. **The line** is built for each account from its signals: at most 5 addresses and 3 servers, the first program and
   how many more, the last time. The account with the most new addresses first.
8. **No line twice** is done once, for every rule, where a message is put together: entries with the same text become
   one, with all their keys, and `[n signals]`.
9. **The sentence at the end** names the command, fixed text (`CloudAlerts.ApproveCommand`).
10. **`azure origins list | add | remove`** writes the settings as `azure hosts` does: numbered from 0, the rest of
    the file untouched, nothing changed on a refusal. It says how to restart the watch; it does not restart it.

## Project Structure

```text
src/IntrusionSentinel.Core/Cloud/SqlOrigins.cs (new), CloudPolicy.cs, CloudQueries.cs, CloudRules.cs, CloudAlerts.cs, CloudReport.cs
src/IntrusionSentinel.Server/Cloud/AzureOptions.cs, AzureEnvFile.cs, AzureSetupCommand.cs, AzureCommand.cs, CloudWatch.cs
src/IntrusionSentinel.Server/Tools/CloudTools.cs      the description of the read-only tool
tests/IntrusionSentinel.Core.Tests/Cloud/SqlOriginsTests.cs (new), CloudRulesTests.cs, KqlAnalysisTests.cs, KqlEngineTests.cs
docs/azure/connect.md, docs/reference.md, CHANGELOG.md
```

## What is not proven here

- **The question on a real workspace.** Microsoft's parser accepts it; the engine runs it in the workflow, on invented
  rows. Nobody read a real workspace with it.
- **That /24 is the right size.** It is small on purpose. Whether the addresses a cloud gives one application stay
  inside a /24 was not measured: the owner's two messages suggest it for one account and not for another.
- **Whose the addresses of the two messages were.** Only the owner knows.
