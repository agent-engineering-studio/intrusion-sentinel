# Research: The watches of Azure, published with the MCP server

Everything here is from the repository's own code, read on 2026-12-31.

## What a watch answers

- **Decision**: publish `/mcp` and `/api/cloud`, each by its exact path.
- **Rationale**: in the Azure mode the server maps the MCP endpoint and one report (`/api/cloud`), both asked for a
  key, and four routes that answer without one (`/healthz`, `/livez`, `/brand`, `/logo`). It has no page, no sign-in,
  no agent-to-agent endpoint. Specification 011 already keeps the routes without a key out of the site.
- **Alternatives**: the whole service under the path, as the block by hand does. Refused for the reason above.

## Which watches are on

- **Decision**: the settings file exists and the unit is enabled (`systemctl is-enabled`).
- **Rationale**: the units are installed switched off; a person enables one to start a watch. A file alone may be a
  draft. A watch that is enabled and stopped keeps its path: nginx answers that the service is not available. Nothing
  enforces that only the watch listens on its port: a path left behind by a watch that was switched off or moved is
  reported by `xrc-check` as a fault.
- **Alternatives**: every file in `azure.d` (publishes a draft); only units that are running now (a watch that restarts
  during the install would lose its path).

## Where the port comes from

- **Decision**: 8472 for the first watch; for a named one the line `Urls=http://127.0.0.1:<port>` of its file.
- **Rationale**: the unit of a named watch refuses to start without exactly one such line, so the file is the truth.
  The first watch's unit sets 8472 itself, and the install already asks its health there.
- **Alternatives**: ask systemd for each unit's environment (more to go wrong, and the same file is behind it).

## A name in a configuration file

- **Decision**: a name is written into the site only when it matches `^[a-z0-9]{1,20}$`.
- **Rationale**: a file name can hold spaces, braces or a semicolon, and nginx would read them as configuration. The
  guide asks for lower-case letters and digits.
- **Alternatives**: quote the name for nginx. A pattern is simpler to check and to test.

## A request of its own

- **Decision**: none. The watches follow the site.
- **Rationale**: on the machine made for Azure the watches are what a caller wants; a second variable would be one more
  thing to forget, and its absence is exactly today's defect. The locks are the same, and the keys are separate.
- **Alternatives**: `MCP_WATCHES=none` to leave them out. Can be added later without changing this behaviour.

## A site that is already there

- **Decision**: a run without `MCP_ALLOW` does not rewrite the site.
- **Rationale**: specification 011 promises it, and a run that does not name `MCP_ALLOW` must not publish more than a
  person asked. The price is that a watch added later needs one more run of the install; `xrc-check` says so. It does
  not cover an administrator who keeps `MCP_ALLOW` in the settings file: there every upgrade is a request, and the
  first one publishes the watches (accepted in the specification's assumptions).
- **Alternatives**: rewrite the site at every install with the ranges it already has. It would make an upgrade from
  0.17.0 publish the watches without a request.
