# Contract: `intrusion_lab_report`

`ReadOnly = true`, role `query`. Registered only on a host with the lab marker, in `logs` mode. No REST, A2A or page.

| Parameter | Meaning |
|---|---|
| `runId` | one run; null = the latest `top` runs |
| `top` | how many runs, newest first, 1 to 100; default 10. Ignored with `runId` |

```json
{
  "host": "lab-01", "lab": true,
  "note": "This describes the lab's test server, built to be attacked. Advice for another server needs that server's own intrusion_posture.",
  "record": {"status": "ok", "rejectedLines": 0, "otherVersionLines": 0},
  "totals": {"detectedAndBlocked": 1, "detectedNotBlocked": 1, "missedGuardianGap": 0, "missedRuleGap": 0, "inconclusive": 0, "partial": 1},
  "runs": [{
    "runId": "run-1a2b3c4d5e6f", "step": 1, "scenario": "web-exploit", "state": "judged", "reason": null,
    "from": "2026-12-27T10:00:00Z", "to": "2026-12-27T10:00:02Z", "unexpectedSignals": [],
    "tests": [{
      "id": "web-exploit", "sources": ["203.0.113.9"], "expected": "type:WebExploitAttempt", "reported": ["WebExploitAttempt"],
      "outcome": "detected-not-blocked", "reason": null, "blockExpected": true, "blockedBy": null, "blockedAt": null, "succeededAt": null, "blockTooLate": false,
      "gapGuardian": null, "gapState": null,
      "launched": 6, "seen": 4, "blocked": null, "countComparable": true, "partial": true, "disagreement": false,
      "actor": "administrator", "finding": "waf-detection-only", "fix": "waf-enable-blocking",
      "comparedWith": "run-0f0e0d0c0b0a", "previousOutcome": "detected-not-blocked", "change": "unchanged"
    }]
  }]
}
```

- `state`: `running`, `settling`, `judged`, `nothing-to-detect`. Only `judged` has outcomes. The run's `reason` is `run-failed`, `run-interrupted` or null: with it,
  `nothing-to-detect` proves nothing.
- `record.status`: `ok`, `missing`, `empty`, `unreadable`, `too-large`. Results already kept are still returned.
- An unknown or malformed `runId` is an error that does not repeat the text received.
- Every string is an identifier or a sentence of the toolkit. No field holds text from the record or the logs, so the answer has no
  `untrusted` list.
- The description tells the agent: `missed-rule-gap` is for the toolkit's developers, never a change of the server; a fix is
  proposed only with `intrusion_propose_fix`, if the person asks, and a person decides on the server.
