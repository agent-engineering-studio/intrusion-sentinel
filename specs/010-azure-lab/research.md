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

**Decision**: `Trials:Targets` on the watching server and `EXTERNAL_TARGETS` in the lab, both needed. Real host names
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
