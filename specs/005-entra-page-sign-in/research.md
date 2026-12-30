# Research: The page is seen only after signing in

## How the server learns that a person holds the Azure role on the machine

The spec left this open. Checked on Microsoft's documentation on 2026-12-30.

- **Decision**: the machine's managed identity lists the role assignments of the signed-in person at the machine's own
  scope, with the filter `assignedTo('{object id}')`, and looks for the built-in role *Virtual Machine Administrator
  Login*, id `1c0163c0-47e6-4577-8991-ea5c82e286e4`.
- **Why**: "List Azure role assignments using the REST API" says that this filter lists the assignments of a user and
  those of the groups the user is in, also through other groups. "Azure built-in roles for Compute" gives the role's id
  and says it is the one with `virtualMachines/loginAsAdmin/action`; *Virtual Machine User Login*
  (`fb879df8-f326-4884-b1cf-06f3ad86be52`) has only `login/action`. The same pages say that Owner and Contributor do
  not let a person sign in to the machine: so they are not administrators of the page either, which is what the spec
  asks ("the same role").
- **Least permission**: `Microsoft.Authorization/roleAssignments/read` on the machine. The built-in *Reader* on the
  machine has it. No permission in Microsoft Graph, no secret: the identity's token comes from the machine.
- **Alternatives considered**: asking Azure with the person's own token (on-behalf-of) needs a client secret on the
  machine and a delegated permission on Azure Resource Manager; a group or an app role in Entra ID would be a second
  list to keep, which the spec forbids.
- **Limits**: an eligible assignment of Privileged Identity Management that is not active is not listed, so it does not
  count until activated. A custom role with the same data action does not count. An assignment with a condition counts
  as it is.

## The sign-in with no secret on the machine

- **Decision**: OpenID Connect, `response_type=id_token`, `response_mode=form_post`, a nonce and a state.
- **Why**: "OpenID Connect on the Microsoft identity platform" documents this request for a web application that only
  needs to know who the person is. The answer is a token signed by Microsoft; it is checked with the published keys, and
  nothing has to be exchanged with a secret. The registration needs "ID tokens" turned on under *Implicit grant and
  hybrid flows*. No access token is asked for or received.
- **Alternatives considered**: the authorization code flow needs a client secret or a certificate on the machine for a
  web application; a federated credential of the managed identity avoids the secret but adds a step in Entra ID and a
  token exchange for no gain here.

## The old password

- **Decision**: accept nginx's `$apr1$` hash for an account that has it, and write PBKDF2-SHA256 for every new password.
- **Why**: FR-017 asks for the same password after the upgrade, and only its hash exists. The apr1 hash is weak by
  today's measure: the upgrade says so and tells how to set the password again.
