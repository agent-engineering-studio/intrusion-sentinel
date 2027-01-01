# Security

- Everything that comes from outside the process is untrusted until validated: requests, files, queues, environment, other services, model and tool output. Validate at the boundary, against what is allowed.
- Untrusted input reaches SQL, a shell, a path, a URL, a template or HTML only through the safe API: parameters, argument lists, an allow-list, escaping. Never by joining strings.
- Every path that reads or changes data checks who the caller is and that the object belongs to them. Deny by default.
- Secrets come from the environment or the secret store, never from code, tests, logs, error messages or commits. A file that git ignores, such as `.env`, is part of the environment. A real-looking fake in a test is built so the scanner does not match it, or its line is marked `gate:allow-secret` and the user is told.
- Do not log credentials, tokens or personal data. An error shown to a caller does not reveal internals.
- Use the platform's cryptography and random generator. Never write your own, never turn off certificate checks.
- A new dependency needs a present need, an exact name checked against the registry, and a pinned version. Say it in the report.
- Do not widen permissions (`.claude/settings.json`, CI tokens, cloud roles) to make something work: ask the user.
- A vulnerability is a bug: use the `bugfix` skill. Keep the way to exploit it out of public issues and commit messages.
