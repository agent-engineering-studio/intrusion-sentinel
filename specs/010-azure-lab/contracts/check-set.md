# Contract: a check set

`lab/attacker/checks/staging.json` and `production.json`. Read at start; a file that does not match stops the console.

```json
{
  "version": 1,
  "limits": { "perSecond": 10, "perTrial": 2000 },
  "scanner": { "tool": "nuclei", "toolVersion": "…", "templatesCommit": "…",
               "templates": ["http/exposures/configs/…", "…"] },
  "tester":  { "tool": "gotestwaf", "toolVersion": "…",
               "families": ["sql-injection", "xss-scripting", "path-traversal", "…"] }
}
```

- `limits` may be lower than the values in the code, never higher: the code's values win.
- Every template is a path inside the copied templates. A template is refused when its own tags name `dos`, `fuzz`,
  `intrusive`, `brute-force` or `takeover`, or when it is not a plain HTTP request.
- Every entry of `production.json` must also be in `staging.json`.
- A test of the console reads both files and fails on any of these rules.
