# Data model

Contracts: [permit](contracts/permit.md), [check set](contracts/check-set.md), [trial record](contracts/trial-record.md).

## On the watching server

**Target** (`Trials:Targets:<n>`): `Host` (exact name, lower case), `Production` (bool), `Watch` (the name of the watch
of Azure that reads its workspace; empty for the default one).

**Permit** (kept in `trial-permits.json`, at most 50, the oldest dropped): `Id` (random, 128 bits, shown once),
`ObjectId` and `Name` of the operator as Entra gave them, `Host`, `Production`, `Watch`, `IssuedAt`, `ExpiresAt`,
`AuthorisationKeptAt` (text, 200 characters, cleaned), `WindowFrom` and `WindowUntil` (production only), `LastCheckAt`,
`LastCheckFrom` (the address of the console's last check), `Revoked`.

A permit **holds** when: not revoked, not expired, inside its window when it has one, the host is still a target, and
the operator is an administrator now.

## In the lab

**Check set**: see its contract. **Trial**: see its contract.

**Outcome**, one for each expected signal of a trial:

| What the console saw | What the watch reported | Outcome |
|---|---|---|
| every request refused or never answered | the signal | `stopped and seen` |
| at least one answered | the signal | `passed and seen` |
| every request refused | nothing, and the source has delivered the trial's time | `stopped, not seen` |
| at least one answered | nothing, and the source has delivered the trial's time | `passed, not seen` |
| anything | the source is missing, or has not delivered that time yet | `not judged` (`source-missing`, `logs-late`) |
| the first request was already refused as the last of the trial before | anything | `not judged` (`address-banned`) |
| stopped before the number of requests the rule needs | anything | `not judged` (`stopped-early`) |
| the application has none of the addresses the scenario needs | anything | `not judged` (`not-applicable`) |
| anything | a signal that names a place, not an address, and counts more requests than the trial sent | `not judged` (`place-hidden`) |
| anything, and the watching server did not see the lab's own address | anything | `not judged` (`address-unknown`) |
