# Test report: tests-call-out

**Verdict: partial.**

## What was run

| Step | Command | Before the fix | After the fix |
|---|---|---|---|
| The guard test | `dotnet test tests/IntrusionSentinel.Core.Tests --no-build --filter "FullyQualifiedName~SentinelHostTests"` | `No_test_file_but_the_shared_host_builds_a_plain_test_server` failed: five files built their own test server | Passes, inside the whole suite |
| The shared host | same filter | `The_shared_host_in_simulated_mode_has_a_fixed_place_and_never_looks_itself_up` passes (it failed once, with the registration removed on purpose, then restored) | Passes |
| The whole check | `scripts/check`, run by the Stop hook outside the sandbox | Passed | Passes |

## What the fix is

Every test that starts the real server goes through `tests/IntrusionSentinel.Core.Tests/Support/SentinelHost.cs`, which
registers a fixed, empty place for the server last, so the lookup of the real one is never built. The five test classes
that built a plain `WebApplicationFactory<Program>` now use it. The server's behaviour in production is unchanged.

## Why partial, not verified

- The reproduction of the report was an outgoing request seen by the sandbox. After the fix the whole suite was started
  inside the sandbox to see that no request is refused any more, and that run hung (the known limit of the build in the
  sandbox on macOS) and was stopped. So the absence of the request was not observed on the network.
- What stands in its place: the guard test, which fails when a test builds a server that can look itself up; the test
  of the registration; and the reading of five reviewers and an aggregator, who found no other plain test server.

## Manual check that would make it verified

On a machine where the suite runs inside a sandbox that reports refused connections, or behind a proxy that logs them:
run `dotnet test IntrusionSentinel.slnx` and see no request to a host outside the machine.

## Left open, found by the diagnosis

- A production defect, to track apart: configured `Site:LocationUrls` are added to the two default services, not put in
  their place.
- Test hosts with real clients that are quiet today: the alert senders in `AzureOnlyModeTests` (a 20 second delay) and
  the registry and DNS lookups in `AgentActionTests` (documentation addresses only).
