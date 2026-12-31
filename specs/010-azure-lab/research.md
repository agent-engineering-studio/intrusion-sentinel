# Research: The application on Azure, tested from the lab

## R1. How the console knows the operator

**Decision**: a permit made on the watching server's page by a signed-in administrator; the console checks its code
with the server's API key.

**Why**: specification 005 keeps the sign-in as a cookie of the page behind the package's nginx and gives no token to
another program (said by the session that builds it, 2026-12-30). Its `GET /auth/admin` answers for a browser, with no
name. `IMachineRoles.IsAdministratorAsync` is the one place that knows the role.

**Considered**: the console signs the person in itself with Entra (a second application registration, a second place
that decides who is an administrator: refused by the requirement that it be the same place); the operator types their
address (not proof); the browser of the console calls `/auth/admin` across origins (the console's server would trust
what a page says).

## R2. Which hosts

**Decision**: `Trials:Targets` on the watching server and `TRIAL_TARGETS` in the lab, both needed. The lab's list is
not `EXTERNAL_TARGETS`: a host listed there can be armed with a key and a name typed by hand, and its scenarios do not
pass through the sender (found by the safety review). A host of `TRIAL_TARGETS` is refused by that older way. Real host names
only in those two files, never in the repository.

## R3. Keeping the two tools inside the limits

**Decision**: both tools are started by the console with a fixed list of arguments built in code. For the scanner: the
check set's templates only, its own rate limit, updates off, no outside callback service, results as lines of JSON, the
mark as a header. For the tester: the fixed families, a delay between requests and one worker, the mark as a header, no
report sent anywhere, results as JSON. All traffic of both goes through a small forwarder inside the attacker that
counts and spaces the requests and refuses any host but the armed one. The tools are aimed at the forwarder's own address on the
attacker's loopback, not told to use it as a proxy: a proxy for an HTTPS address only carries a closed tunnel, where
nothing can be counted or marked. So a tool never learns the application's address: the limit holds even if a tool's own option does
not do what its documents say.

**Why**: FR-010 asks that no setting can make a flood, and a third party's option is not ours to promise.

**To confirm at the first task of each tool**: the exact names of these options on the pinned version, and that each
tool works when its target is the forwarder's address.

**Confirmed on the pinned versions (2026-12-30)**, by reading each tool's own help inside the attacker's image:

- Scanner, Nuclei 3.11.1 (release archive checked by SHA-256 for amd64 and arm64), templates at commit `7d56adf8`
  (tag v10.5.5): `-u`, `-t`, `-H`, `-rl`, `-c`, `-bs`, `-pc`, `-timeout`, `-retries`, `-dr` (no redirects), `-ni` (no
  outside callback service), `-duc` (no update check), `-jsonl`, `-or` (no request or answer in the results),
  `-nc`, `-silent`, `-no-stdin`.
- Tester, GoTestWAF v0.5.11, built from its source at commit `5daeba07` (it publishes no binary; the source archive
  is checked by SHA-256): `--url`, `--testCasesPath`, `--configPath`, `--addHeader`, `--workers`, `--sendDelay`,
  `--randomDelay`, `--maxIdleConns`, `--maxRedirects`, `--reportFormat` (`json` or `none`), `--reportPath`,
  `--noEmailReport`, `--skipWAFBlockCheck`, `--skipWAFIdentification`, `--blockStatusCodes`, `--quiet`.
- The image keeps only the templates and the families that `lab/attacker/checks/staging.json` names (a build step,
  `lab/attacker/pick_checks.py`), and a test in the image fails when the two differ or a template's own tags are of a
  forbidden kind. Templates that carry a list of paths to try (`phpinfo-files`, `swagger-api`, the backup files) were
  left out: one of them alone sends tens of requests.
- Both tools work when their target is the forwarder: run against `lab-01` with `make lab-check-trials` (the scanner
  59 requests for the 15 checks, the tester 428 for the 8 families, each family with an equal share of the trial).
- The tester stops with an error of its own when `--randomDelay` is 0: it is 1. Its two availability checks for
  GraphQL and gRPC are switched off (`--skipGraphQLCheck`, `--skipGRPCCheck`): they are requests to paths nobody chose.
- The tester is run once for each family, so the count by family is the forwarder's own, and no report of the tool is
  read. A tool that ends with an error nobody asked for is said in the trial and fails `make lab-check-trials`.
- The scenario of the refused requests needs addresses of the application that ask who is calling. A person may give
  up to 20 of their own in `TRIAL_PROTECTED_PATHS` (in `lab/.env`, never in the repository); eight usual ones are tried
  otherwise. When none of them answers 401 or 403 the trial is `not judged`, with the reason `not-applicable`.

**Considered**: trusting the tools' own rate options alone (not ours to promise); writing the checks by hand (not what
a stranger's tools find, which is the request).

## R4. Telling our requests from a stranger's

**Decision**: by the address the trial left from, the trial's times, and the mark in the organisation's own logs. The
watch's signals name an address or a place; the console needs its own public address, and gets it from the watching
server, which sees it when the console checks the permit.

**Limit**: where the application's log hides the address, the signal names a country and a city: the outcome is then
`seen` only if no other request from that place is in the signal's count, otherwise `not judged`.

## R5. The wait for Azure's logs

**Decision**: each scenario waits up to 20 minutes after its end, asking `/api/cloud` every minute, and stops at the
first matching signal. After that: `not judged`, reason `logs-late`, unless the source's last record is later than the
trial's end, in which case `not seen`.

**Why**: the watch asks by time of arrival and its round is a few minutes; Azure's own delay is usually minutes too.
A source whose freshness is later than the trial has delivered that time.

## R6. Stopping by itself

**Decision**: a trial stops when, over its last 20 requests, more than half got a server error or no answer, and at
once after three requests in a row that got no answer. Requests refused by the web firewall (403, 429) are results, not
a reason to stop.
