# Contract: a trial record

One JSON line for each trial in `trials.jsonl`, in the attacker's volume, and the same facts in the audit log.

```json
{"trial":"t-20261230-0007","scenario":"azure-exploring","host":"…","production":false,
 "operator":"…","permitExpiresAt":"…","startedAt":"…","endedAt":"…","endedBy":"finished|person|errors|permit|limit",
 "from":"203.0.113.7","sent":64,"answered":3,"refused":58,"noAnswer":3,
 "byFamily":{"sql-injection":{"sent":40,"refused":38,"answered":2}},
 "passed":[{"family":"sql-injection","path":"/api/items","status":200}],
 "expected":[{"rule":"request-sql-injection","outcome":"passed and seen","reason":null,"judgedAt":"…"}]}
```

- `passed[].path` is the path only, no query and no payload, at most 120 characters, cleaned.
- No key, no code of a permit, no text of a payload, no body of an answer.
- `operator` is what the watching server answered, never what a person typed.

A family of the scanner may also carry `notApplicable`: the checks of a path the application does not have (404), which
are neither stopped nor passed.
