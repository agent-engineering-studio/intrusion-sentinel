# Contract: the permit

All three routes are on the watching server. None is an MCP tool.

## `GET /auth/trial-targets` (the page's session)

For an administrator who signed in with Entra: `200 {"targets":[{"host":"…","production":false,"watch":"…"}]}`.
Otherwise as `GET /auth/admin` of specification 005 (401, 403, 404), and 403 for a password sign-in.

## `POST /auth/trial-permits` (the page's session)

Body: `{"host":"…","minutes":30,"authorisationKeptAt":"…","windowFrom":"…","windowUntil":"…"}`.

- The role is asked again from Azure (`fresh: true`).
- `403` not an administrator, or not an Entra sign-in. `400` host not a target, minutes over the limit (60, or 30 for
  production), no text for the authorisation, production with no window or outside it.
- `409` when a permit for the same application is live: one at a time.
- `201 {"code":"…","expiresAt":"…"}`. The code is shown once, on the page, for the person to copy into the console.
- Written in the server's audit log: who, host, until when. Never the code.

## `POST /auth/trial-permits/withdraw` (the page's session)

For an administrator who signed in with Entra, body `{}`: every live permit stops holding. `200 {"withdrawn":1}`. Written in
the server's log with who asked.

## `POST /api/trial-permits/check` (the server's API key)

Body: `{"code":"…"}`. Answers `200 {"holds":true,"operator":"…","host":"…","production":false,"watch":"…","expiresAt":"…","seenFrom":"203.0.113.7"}`
or `200 {"holds":false,"reason":"expired|revoked|not-administrator|not-a-target|outside-window|unknown"}`.

- A wrong code and an unknown one answer the same, after the same time.
- The role is asked again from Azure at most once a minute for a person; if Azure does not answer, `holds` is false.
- `seenFrom` is the address the request came from: the one in `X-Real-IP` when the request comes from the host's own
  nginx, which must set it. The console judges nothing when it is not an address of the internet (`address-unknown`).
- `watchAlsoReadsProduction` (bool) is also in a `holds: true` answer: the permit is for staging and a production target
  has the same watch. The console says it before a trial.
- The console does not take the watching server's address from its page: `TRIAL_SERVER` and `TRIAL_SERVER_KEY` are in
  the lab's `lab/.env`, with `TRIAL_WATCH_API` and `TRIAL_WATCH_KEY` when the watch of Azure answers elsewhere. HTTPS only.
- At most 30 checks a minute for a key; over that, `429`.
