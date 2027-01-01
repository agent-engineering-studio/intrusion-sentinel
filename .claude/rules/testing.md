---
paths:
  - "tests/**"
  - "test/**"
  - "**/__tests__/**"
  - "**/*.{test,spec}.{ts,tsx,js,jsx,mjs}"
  - "**/test_*.py"
  - "**/*_test.{go,py}"
  - "**/*{Test,Tests}.{cs,java,kt}"
---
# Tests

- A failing test is information. Never delete, skip or loosen one to get a pass. If the test itself is wrong, say why in the report.
- The expected value comes from the spec or the bug report, not from the current output.
- One behaviour per test, with a name that says which behaviour broke.
- No sleeps, no real network, no dependence on order. Control the clock and the random seed.
- Mock only at process, network and clock boundaries.
- A flaky test is a bug: use the `bugfix` skill, do not add a retry.
