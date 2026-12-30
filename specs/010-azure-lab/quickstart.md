# Quickstart: proving it works

## In the lab (an agent may run this)

1. `make lab-up`. The console lists, apart from the others, the scenarios "Azure · …", the scanner and the tester.
2. Start each against `lab-01`. Expected: the console's log shows the number sent within the staging limit, the mark
   on every request (seen in `lab-01`'s nginx log), and for the tester a count by family.
3. Start the scanner, press stop. Expected: no request after 10 seconds; the trial is recorded as ended by a person.
4. `make lab-check-trials`: runs the console's tests (limits, check sets, the comparison on stored answers of
   `/api/cloud`) and the three scenarios against `lab-01`. Expected: all pass, and `make lab-isolation-check` still
   passes.
5. Try to arm a host that is not `lab-01` with no permit, with an expired one, and with a host not in
   `EXTERNAL_TARGETS`. Expected: three refusals in the audit log, and nothing sent.

## On staging (a person, with the written authorisation)

1. On the watching server: add the staging host to `Trials:Targets`, restart. In the lab: add it to
   `EXTERNAL_TARGETS`.
2. Sign in to the watching server's page with Entra, ask for a permit for staging, copy the code into the console.
   Expected: the console shows the operator's name as the server gave it.
3. Start "Azure · exploring". Expected: within 20 minutes an outcome for the rule, and a message of the watch.
4. Have the role taken away from a second person who holds a permit. Expected: their next trial is refused.

## On production (a person, inside the declared window)

As staging, with the production limits. Tell the people on duty the window and the mark first.
