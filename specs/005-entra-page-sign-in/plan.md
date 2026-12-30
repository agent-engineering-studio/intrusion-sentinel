# Implementation Plan: The page is seen only after signing in

**Spec**: [spec.md](./spec.md) · **Research**: [research.md](./research.md) · **Tasks**: [tasks.md](./tasks.md)

## Summary

Today the package's nginx decides who reads what: four routes of the map are open, the rest asks for one shared user and
password (HTTP Basic). After this feature the **server** decides, and nginx only carries the request. A person signs in
on the page, the server gives the browser a session, and each thing the page reads is answered by what that person is:
nobody, a viewer, an administrator.

## Technical context

- .NET 10, ASP.NET Core minimal APIs; the page is one static file (`wwwroot/index.html`); nginx site written by
  `deploy/linux/dashboard.sh`.
- One new package: `Microsoft.AspNetCore.Authentication.OpenIdConnect` (Microsoft's own handler: it checks the signature,
  the issuer, the audience, the nonce and the state of a sign-in answer). The session is ASP.NET's cookie handler.
- `Azure.Identity` (already there) for the machine's identity, to read the role.
- The page exists only in the host mode (and the collector); the `azure` mode has no page and is not touched.

## Constitution check

- **Read-only**: no MCP tool, no action. The page still only reads. The only new things written are the session cookie
  and the accounts file, which a person on the server writes with a command as root.
- **Logs are untrusted**: an account name typed at the sign-in is text from outside: checked against a fixed alphabet
  before it is logged or looked up.
- **A test for every detection**: the new fail2ban jail gets its mapping and a test.
- **Who decides what**: changed on purpose, by an approved specification. The keys of the agents are not changed.
- No customer's or tenant's name. Addresses in tests are RFC 5737.

## How it works

### The gate

The package's nginx adds the page's own key (id `dashboard`) to what it passes. That key now means "this request comes
from the page, a person is behind it". For a request with that key the server asks for a session:

| Who | The map's four routes (`summary`, `banned`, `site`, `azure-places`) | Every other `GET /api/...` | Anything that is not a GET |
|---|---|---|---|
| nobody | 401 | 401 | 401 |
| viewer | answered, in the public view | 403 "not an administrator" | 403 |
| administrator | answered, in the public view (as before) | answered | 403 |

The refusal comes before the route runs: no count, no timing of the data. A request with any other key (an AI agent, the
REST API) does not pass through the gate: it works as today (FR-004). `/brand` and `/logo` with the page's key ask for a
session too, so the sign-in shows the product's own name and logo and no name of the installation. `/livez` and
`/healthz` stay open. There is no setting that opens the map (FR-005).

### The session

A cookie `__Host-xrc-page`: HttpOnly, Secure, SameSite=Lax, ended by the browser's closing, by the sign-out, and after
`Page:SessionHours` (default and maximum 8) with no renewal. It holds the account and how it signed in, never the kind:
the kind is looked up at every request, so a removed account or a removed role takes effect without a sign-out. The keys
that protect it live in memory: a restart of the service ends every session.

### The password sign-in (default)

- Accounts in `/etc/intrusion-sentinel/page-users`, one a line: `name:kind:hash`, root and the service's group only.
- New hashes: PBKDF2-SHA256, 210 000 rounds, 16 bytes of salt. Old hash accepted: the `$apr1$` one that nginx's file
  held, so the account of an existing install enters with the same password (FR-017). `dashboard.sh` copies it once, as
  an administrator.
- `xrc-page add|remove|password|list` (root) calls the binary (`page ...`), which reads the password from the standard
  input and writes the file. A password is never an argument and is printed only when the command made it.
- Wrong passwords: counted by account and by address; after 5 in 15 minutes the next ones are refused for a time that
  doubles (30 seconds to 15 minutes) with `429`. nginx's log of the page records each refused sign-in, and a fail2ban
  jail (`sentinel-page`) reads it: the ban is in fail2ban's log, which the toolkit reads (FR-018).

### The Entra sign-in

- OpenID Connect with `response_type=id_token` and `response_mode=form_post`: the answer is a signed token, checked
  against Microsoft's published keys. **No client secret and no certificate on the machine** (FR-014 holds because there
  is nothing to keep). The registration must be single-tenant with "ID tokens" on.
- Accepted only when the token's tenant is the configured one (FR-009). `prompt=select_account`, and the sign-out also
  ends Microsoft's session in that browser.
- **Administrator** (FR-010): the machine's identity asks Azure Resource Manager for the role assignments of that
  person on the machine (`.../roleAssignments?$filter=assignedTo('{object id}')`, which follows groups). The person is an
  administrator when one of them is the built-in role *Virtual Machine Administrator Login*
  (`1c0163c0-47e6-4577-8991-ea5c82e286e4`) at the machine or above it. *Virtual Machine User Login* is not enough.
  The identity needs `Microsoft.Authorization/roleAssignments/read` on the machine (the built-in *Reader*). A person
  gives it; the server changes nothing in Azure (FR-013).
- Checked at sign-in and kept at most `Page:Entra:RoleCheckMinutes` (default 30, maximum 60). An answer that is missing,
  refused or not understood is "viewer", kept one minute (FR-011).
- `xrc-page entra` checks the values (formats, that Microsoft's sign-in knows the tenant, that the identity can read the
  roles), writes `/etc/intrusion-sentinel/page.env`, restarts the service and says the two addresses to register.
  `xrc-page password` goes back.

### The page

At load it asks `/auth/me`. Not signed in: only the sign-in is drawn and nothing else is asked. Viewer: the map, no
other tab. Administrator: everything. A `401` at any time brings the sign-in back. The wanted tab is kept in the
browser's session storage across the sign-in: the server only ever sends back to `/` (FR-007).

## Data model

- **PageAccount**: `Name` (`[A-Za-z0-9._@-]{1,64}`), `Kind` (`admin` or `viewer`), `Hash`.
- **PagePerson**: `Name`, `Method` (`password` or `entra`), `Id` (the object id, Entra only), `Admin`.
- **PageOptions** (`Page`): `SignIn`, `AccountsFile`, `SessionHours`, `KeyId`; `Entra`: `TenantId`, `ClientId`,
  `PublicUrl`, `MachineId`, `IdentityClientId`, `RoleCheckMinutes`.

## Files

- `src/IntrusionSentinel.Core/Page/`: `Apr1.cs`, `PageAccounts.cs`, `SignInThrottle.cs`, `MachineRole.cs`.
- `src/IntrusionSentinel.Server/Page/`: `PageOptions.cs`, `PageAccountsFile.cs`, `MachineRoles.cs`, `PageSignIn.cs`
  (schemes, routes, gate), `PageCommand.cs`.
- `src/IntrusionSentinel.Server/Program.cs`, `RestApi.cs`, `wwwroot/index.html`.
- `deploy/linux/dashboard.sh`, `xrc-page`, `install.sh`, `xrc-check`, `intrusion-sentinel.service`, `deploy/package.sh`,
  `deploy/docker/`.
- Tests in `tests/IntrusionSentinel.Core.Tests/Page/`.
- `docs/reference.md`, `docs/install.md`, `docs/azure.md`, `CHANGELOG.md`.

## What is not done here

- No list of people in Entra ID who may see the map: the organisation restricts the registration there.
- No custom role: only the built-in one counts as administrator.
- Guests invited into the organisation's directory are accounts of that directory: Entra ID decides, not the page.
