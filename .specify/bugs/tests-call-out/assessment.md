# Bug Assessment: tests that start the server ask two public services where it is

- **Slug**: tests-call-out
- **Created**: 2027-01-01
- **Source**: pasted text
- **Verdict**: valid
- **Severity**: medium. No data or production impact, but every developer, CI and Stop-hook run can send requests (with
  the machine's public address) to two third parties, and it breaks the repository's scope for agents. Long-standing,
  not a regression of the current branch.

## Report (verbatim or summarized)

> Tests that start the real server (WebApplicationFactory<Program>) let HttpSiteLocation ask two public location
> services (default LocationUrls in src/IntrusionSentinel.Core/Guard/GuardQueries.cs) for the server's place: every
> dotnet test sends requests outside the machine. No test may call out.

Evidence supplied with the report: `dotnet test IntrusionSentinel.slnx --no-build` in the macOS sandbox gave two denied
connections, to `ipwho.is` and `ipapi.co`, port 443.

## Symptom

A test host in `simulated` mode that lives longer than 3 seconds sends a GET to the first location service, and to the
second if the first gives no usable answer. Expected: no test contacts a host other than the local machine.

Correction to the report: it is not certain on every run. It needs one affected host to live past the 3-second timer.

## Reproduction

Reproduced without contacting anything outside, with a throwaway program outside the repository
(`/private/tmp/claude-501/s/514094993333/scratchpad/callout/`, temporary). It starts the built server through
`WebApplicationFactory` with the settings of the test hosts, prints the default `LocationUrls`, replaces them with
loopback addresses before the start, and gives every request on the default proxy to a closed loopback port.

Command, from that folder, with `ASPNETCORE_TEST_CONTENTROOT_INTRUSIONSENTINEL_SERVER` set to the server's source folder
and `DOTNET_USE_POLLING_FILE_WATCHER=1`, `DOTNET_hostBuilder__reloadConfigOnChange=false`:

`dotnet run/callout.dll simulated azure stub`

```
mode simulated: ISiteLocation=HttpSiteLocation; default urls=[https://ipwho.is/, https://ipapi.co/json/]; started at 0.3s; outgoing=[http://127.0.0.1:9/first at 3.2s, http://127.0.0.1:9/second at 3.2s]
mode azure: ISiteLocation=none; default urls=[none]; started at 0.0s; outgoing=[]
mode stub: ISiteLocation=NoSite; default urls=[https://ipwho.is/, https://ipapi.co/json/]; started at 0.1s; outgoing=[]
```

`stub` is `simulated` plus the replacement that `AzureOnlyModeTests` already uses. Two earlier attempts did not start
(missing assemblies), and one timed out after 5 minutes waiting for the host; it worked with file watching off, so the
sandbox's file watching is the likely reason, not proven. `dotnet test` was not run, as instructed.

## Suspected Code Paths

The path of the request, in order:

- `src/IntrusionSentinel.Server/Program.cs:239` - binds `SiteOptions`; no test sets a `Site:` key, so the defaults apply.
- `src/IntrusionSentinel.Core/Guard/GuardQueries.cs:21` - the two default public addresses.
- `src/IntrusionSentinel.Server/Program.cs:236-245` - registers `HttpSiteLocation` in every mode except `azure` and
  `collector`, when `Perimeter:AzureOnly` is off. `simulated` is included.
- `src/IntrusionSentinel.Server/Program.cs:267` and `:300` - two hosted services (`AlertService`, through `GuardQueries`,
  and `ActionWatcher`, through `ActionService`) resolve it at the start. No request to `/api/site` is needed.
- `src/IntrusionSentinel.Server/Sources/HttpSiteLocation.cs:28` - the constructor starts a timer: 3 s, then 30 min.
- `src/IntrusionSentinel.Server/Sources/HttpSiteLocation.cs:75` - the GET, one per address until one answers.

Test hosts (all five places that build `new WebApplicationFactory<Program>()`; the other matches are fields,
parameters and calls on these):

| Host | Can call out |
|---|---|
| `tests/IntrusionSentinel.Core.Tests/Page/PageGateTests.cs:34` | Yes |
| `tests/IntrusionSentinel.Core.Tests/Page/EntraSignInTests.cs:57` | Yes |
| `tests/IntrusionSentinel.Core.Tests/Trials/TrialRoutesTests.cs:68` | Yes, both variants |
| `tests/IntrusionSentinel.Core.Tests/Cloud/AzureModeTests.cs:19` | Yes for `App("simulated")` (two tests); no for `App("azure")` |
| `tests/IntrusionSentinel.Core.Tests/Perimeter/AzureOnlyModeTests.cs:197` | No: line 210 registers `NoSite` |

## Root Cause Hypothesis

**Confidence: high.** The server's default is to look itself up on the internet, and four of the five test hosts start it
with that default. `HttpSiteLocation` builds its own `HttpClient`, so a test has no handler to replace. The fifth host
already replaces the service, with the comment "a test asks nothing to anyone": the protection was written for one class
and not shared.

Hypotheses checked:

1. *A test host's background timer makes the call.* Confirmed: request at 3.2 s, with no HTTP request to the server.
2. *A request to `/api/site` or `/api/guardians` causes it.* Ruled out: the reproduction sends none.
3. *Other code makes it.* Ruled out for these two hosts: the addresses appear in `src` only in `SiteOptions`, read only
   by `HttpSiteLocation`, which no test constructs directly.

History: the lookup came with `d38ab1e` (2026-11-13). `301ae13` (2026-12-28) added the first
`WebApplicationFactory<Program>` tests; `1e2bee6`, `f81b9b1` and `0c57bd9` (2026-12-30) followed.

## Other code that tests start and that could call out

Read, not run. None of these sends anything in the tests as written, in a clean environment.

| Where | Why it is quiet today | What would make it call out |
|---|---|---|
| `AgentActionTests.cs:455`: default `InvestigationOptions` (RDAP and reverse DNS on), a real `HttpClient`, `outside: true` | The simulated attackers are documentation addresses, which are never looked up | A simulated attacker outside RFC 5737 |
| `AzureOnlyModeTests.cs:214` and `:233`: alert channels set, real senders | `AlertService` waits 20 s before its first run | A test host alive for 20 s |
| `AzureModeTests.cs`, `azure` mode: real Log Analytics client, `environment` credential | No `AZURE_*` variable: fails locally (seen: `CredentialUnavailableException`) | `AZURE_*` credentials in the developer's or CI's environment |
| Any host: `Alerts__*`, `APPLICATIONINSIGHTS_CONNECTION_STRING`, `Investigation__*` | Not set; the hosts do read the environment | Those variables set where the tests run |
| `EntraSignInTests`, `TrialRoutesTests`: Microsoft sign-in and machine roles | Static configuration and a fake `IMachineRoles` | A new Entra host without them |
| `ActionWatcher` (AbuseIPDB report) | Needs an approved report and a key | Both set in a test |

Other tests pass `InvestigationOptions { Rdap = false, ReverseDns = false }`, a fake handler, a fake `ILogAnalytics` or a
stub on the `PATH`. `AgentWorker` and the blob store are not started by any test. No update check was found in `src`.
`KqlEngineTests` is skipped unless `KUSTO_EMULATOR` is set.

Outside the tests themselves, `scripts/check` also runs `dotnet list package --vulnerable`, which needs the package
registry by design. That is not this bug.

## Proposed Remediation

**Preferred**: one shared test host, for example `tests/IntrusionSentinel.Core.Tests/TestServer.cs`, a subclass of
`WebApplicationFactory<Program>` that registers a fixed `ISiteLocation`, as `AzureOnlyModeTests` does. The five hosts use
it and keep their own settings; the private `NoSite` goes away. Production code does not change.

All of this is in test files, which `bug-fixer` may not edit: `test-writer` has to do it, or the coordinator decides.

**Production defaults must stay unchanged.** The lookup is documented (`docs/reference.md:2378`), shipped in
`deploy/linux/appsettings.Production.json`, and places the server on the map.

**Alternatives**:

- *Smallest edit*: repeat the `NoSite` line in the four hosts. The next host can forget it again.
- *Existing option*: set `Site:LocationFile` to a file that holds `{}`. `HttpSiteLocation.cs:37` then never reaches the
  services. If the file is missing or unreadable it silently calls out, so it fails open.
- *Setting `Site:LocationUrls`*: **does not work**. See the next section.
- *An extra net for the whole test process*: a module initializer that sets `HttpClient.DefaultProxy` to a closed loopback
  port. It stopped this call in the reproduction and would also catch other clients on the default proxy. It does not cover
  DNS lookups or handlers with `UseProxy = false` (`MetadataSiteLocation`). The proxy must return a loopback address, not
  throw: as far as I know .NET treats an exception there as "no proxy" (not tested).
- *A production switch such as `Site:Locate=false`*: useful to customers, but a product change, and not needed here.

**Files likely to change**:

- `tests/IntrusionSentinel.Core.Tests/TestServer.cs` (new)
- the five test classes in the table above

**Tests to add or update**: see "Test to write".

## Related defect: the addresses cannot be removed by configuration

.NET adds configured list items to the default list instead of replacing it. Observed with the built `SiteOptions`:

```
bind LocationUrls:0="": ['https://ipwho.is/', 'https://ipapi.co/json/', '']
bind LocationUrls="": ['https://ipwho.is/', 'https://ipapi.co/json/']
bind LocationUrls:0=http://127.0.0.1:9/only: ['https://ipwho.is/', 'https://ipapi.co/json/', 'http://127.0.0.1:9/only']
```

So a customer who sets `Site:LocationUrls` to their own service still has the two public ones asked first, and the
documentation suggests otherwise. This is a production matter with its own fix and test: track it separately.

## Test to write

Level: xUnit, in `IntrusionSentinel.Core.Tests`. Neither test makes a connection.

1. **Fails today.** Input: the `.cs` files under `tests/IntrusionSentinel.Core.Tests`. Look for
   `new WebApplicationFactory<Program>`, leaving out the shared host and the test's own file (or build the searched text from
   two parts). Expected: none. Actual today: `PageGateTests.cs`, `EntraSignInTests.cs`, `TrialRoutesTests.cs`,
   `AzureModeTests.cs`, `AzureOnlyModeTests.cs`.
2. **Proves that the shared host is safe.** Input: the shared host in `simulated` mode with no other setting. In a
   `ConfigureServices` callback added last, record the last `ISiteLocation` registration. Expected: it is the fixed one.
   Against a plain factory the actual value is `HttpSiteLocation`, as the reproduction shows. To see it fail safely, write
   the shared host first without the replacement, and have the callback register a fixed location after recording, so the
   real one is never constructed.

Do not prove it by waiting for the timer or by resolving `HttpSiteLocation` with its defaults: a failing run would call out.

## Risks & Considerations

- Test 1 reads source text. It is a guard on a convention; test 2 is the one about behaviour.
- The replacement must be the last registration. `ConfigureServices` on the factory ran after the server's own
  registrations in the reproduction.
- Until this is fixed, a run outside the sandbox, such as the Stop hook's, can still call out.

## Open Questions

- Which tests passed 3 seconds in the reported run is not known. It would need per-test timings.
- [NEEDS CLARIFICATION: should the `simulated` mode look up the real machine's place at all? It shows an invented host.
  That is a product decision, not needed for this fix.]
