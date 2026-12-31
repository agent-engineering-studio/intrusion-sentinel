# Data Model: The guardians, installed on every machine

Both files are in `/var/lib/sentinel-toolkit`, owner root, mode 0644, tab-separated, one line a guardian, written
whole to a temporary file and moved into place. The service reads them and cannot write them.

## The choice of a person: `guardians-left-out.tsv`

| Field | Rule |
|---|---|
| name | one of the default set |
| since | the day it was left out, ISO 8601, UTC |

- A line is added by `--without <name>` or `GUARDIANS_WITHOUT`, and only if it is not there: the day is the first one.
- A line is removed by `--with <name>` or `GUARDIANS_WITH`.
- A run with `--only` reads and writes nothing here, and writes no outcome either: an image's build and each start of
  its container are not an install on a machine.
- A line with a name that is not in the default set is ignored, and said.

## The outcome of the last run: `guardians.tsv`

| Field | Rule |
|---|---|
| name | every guardian of the default set, and each one named with `--with`, once |
| outcome | `installed` (by this run), `present` (already there: the toolkit's, set up again, or the organisation's own, left untouched), `left-out`, `unavailable`, `failed` |
| reason | empty, or one of `memory`, `kernel`, `no-web-server`, `web-server-broken`, `needs-other`, `install-failed` |
| has, needs | two whole numbers, or empty: megabytes for `memory` |
| at | the time of the run, ISO 8601, UTC |

- `unavailable` and `failed` always have a reason. `installed` and `present` never do.
- The server treats a line it cannot read as absent, and a file that is absent as "an install of an earlier version":
  the guardians then show as today, `ok` or `missing`.

## What the server gives: `GuardianStatus`

| Field | From |
|---|---|
| status | as today, and: `left-out` when the guardian is not installed and the choice names it; `unavailable` when it is not installed and the outcome says so. A failed installation stays `missing`, with the reason |
| outcome | the outcome file |
| reason | a sentence the server writes from the code and the numbers |
| leftOutSince | the choice file |

What is on the machine wins over the files: a guardian that is installed and running is `ok` whatever the files say.

## The posture

| The guardian is | Finding |
|---|---|
| missing, no outcome | as today (`ids-missing`, `host-monitor-missing`, `waf-missing`, `fail2ban-missing`, `audit-missing`) |
| `unavailable` or `failed` | the same finding, with the reason as evidence; the fix is the command only when it would work here |
| `left-out` | none of its own. One finding for all of them: `guardians-left-out`, low, that names each and the day |
