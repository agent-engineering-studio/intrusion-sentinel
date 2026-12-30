# Implementation Plan: Attempts that were refused, in the watch of Azure

**Branch**: `008-refused-attempts` | **Date**: 2026-12-30 | **Spec**: [spec.md](./spec.md)

## Summary

Three questions to the workspace and three rules, in the watch of Azure that exists. One reads the database audit
(`refused-sql-logins`), two read the application's log of requests (`exploring-requests`, `request-sql-injection`). They
go through the same reading, state, messages and check as the other rules: nothing is added to the server but settings.

## Technical Context

**Language/Version**: C# on .NET 10, KQL | **Dependencies**: none new | **Storage**: the state file that exists |
**Testing**: xUnit; Microsoft's KQL parser on any computer; Microsoft's query engine in the workflow `Azure queries`

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No tool, no action, no change to who decides what. The watch reads |
| II. Logs are untrusted | Pass. Account names, programs, addresses of requests are cleaned and cut before they are shown; none is placed in a query. The only values in a query come from the settings, as JSON literals |
| III. A test for every detection | **Partly.** Each query runs on the engine and each rule and form of injection has a unit test, with normal addresses that must not match. But the rows are written by hand in the documented columns, not taken from real logs made anonymous, as the principle asks: the real logs are an organisation's own and are not in this repository. Said in the guide and in the changelog; T011 is the check on a real workspace, by a person |
| IV. Defensive and lab-only | Pass. Nothing is contacted |
| V. The core stays pure | Pass. Queries and rules are in Core, without I/O |
| VI. Documentation follows behaviour | Pass. `docs/azure.md`, `docs/reference.md`, `CHANGELOG.md` in the same change |

## Decisions

- **Refused logins are counted by server**, not by address: a dozen addresses that try one account are one attempt, and
  ten attempts from ten addresses would pass under a threshold by address.
- **"Entered" is an address of those refused that the audit also shows with something that succeeded.** It makes the
  signal critical and gives it another key, so that it is said again when a refused address begins to pass. An
  application with a wrong password in one of its settings can look like this: the message says what to check.
- **A place is the address, or the country and the city when the log hides it** (`0.0.0.0` or nothing). The signal says
  that it is hidden. It is the only grouping the application's log allows.
- **Exploring counts different addresses of the application, not requests alone**, so that a client that repeats one
  call is not reported. "Answered" counts the requests of the same place answered by the **functions that refused it**:
  a public page it also opened says nothing.
- **Requests for pages that do not exist are left out** (spec, Edge Cases).
- **The forms of injection are one fixed expression**, applied to the address decoded and in lower case. It is in Core,
  and the same text is tested with .NET's own expressions on addresses that must and must not match. The engine uses
  another library (RE2): the engine test is the judge.
- **In the everyday window the count is of the window; after a stop it is by clock hour**, as the firewall's rule does,
  so that a window of a day does not add up a normal day's refusals.
- **Three rules can be switched off by name** (`Azure:DisabledRules`). The others cannot: they report what was obtained.
- **The thresholds are settings** with the defaults of the spec.

- **A name read from a log that reads as text written for an AI is left out, one name at a time.** An account name and a
  program's name are chosen by whoever tries to sign in, without a password: this rule is the first that shows them
  after a login that failed.
- **A place named as known by country and city is still reported when something answered** (safety review): where the
  log hides the address, a city is everyone in it.
- **Fewer than three requests with a form of injection, none answered and none slow, are not a signal** (safety review).

- **Where the address is hidden, an exploring place is high only when the refusals are more than the answers**
  (detection review): the normal users of a city are answered far more often than refused.
- **The forms of injection were widened and narrowed** (detection review): no space needed around `or`, a closing
  bracket or a double quote before it, numbers without a quote, a comment in place of a space; and a comparison must
  follow, so that a filter such as `eq 'x' and (price lt 5)` or a search for `'foo' and 'bar'` is not one.
- **"Made to wait" counts only the forms that make the database wait**; a server error counts as medium.
- **A lower message says "in this reading"**: the key of a signal carries what was obtained, so a signal that was
  critical can be followed by a lower one when the successful event leaves the window. It is not a retraction.

## Not done, and said

- After a stop the count is by clock hour: attempts split across two clock hours can be missed in that one reading.
- The different addresses of the application are counted by path: an exploration that changes only the query string is
  not seen.
- Which address Application Insights records behind a gateway is not verified: a caller who can write it can change
  place at each request.

- The thresholds have no upper limit: a very high one switches a rule off without `rulesOff` saying so. It is so for
  the firewall's threshold too.

- The rule does not read a gateway's or a web server's log, which hold the real address: the watch has no source for
  them. It is the next step, with the map of [Azure-only mode](../004-azure-only-mode/spec.md).
- SC-002 (no more than one signal a day on an application that is not under attack) needs real logs and a person.
- It is not verified on a real workspace that a login stopped by the server's firewall is written in the audit with an
  action that holds `FAILED`.
