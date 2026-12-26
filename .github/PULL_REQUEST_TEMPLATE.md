## What changes and why

<!-- One or two sentences. Link the issue if there is one: Fixes #123 -->

## How I checked it

- [ ] `dotnet test` passes
- [ ] New detections or parsers come with tests using real, anonymised log lines (RFC 5737 addresses)
- [ ] Tried in the Docker lab (`make lab-up`), if it changes what the toolkit sees or does

## Safety

- [ ] An AI agent can do nothing more on its own than before; if it can, a specification in `specs/` says so and a person approved it
- [ ] Text from logs is treated as untrusted data, never as instructions
- [ ] No keys, passwords or real personal data in the change
- [ ] Lab scenarios target only `lab-01` (see RESPONSIBLE_USE.md)
- [ ] If an AI agent helped: it worked in a sandbox, on the repository and the lab only (see CLAUDE.md)
