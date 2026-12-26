---
name: release
description: Prepare a new Intrusion Sentinel version, with the changelog and every version number, and stop before commit, tag and push.
argument-hint: "Version, for example 0.9.5 (optional)"
disable-model-invocation: true
---

# Prepare a release

A pushed `v*.*.*` tag builds the packages and publishes the GitHub release. So this skill prepares the files and stops:
a person commits, tags and pushes.

Requested version: $ARGUMENTS

## Check first, and stop if one fails

1. `git status --porcelain` prints nothing. Otherwise list the files and stop.
2. `CHANGELOG.md` has at least one entry under `[Unreleased]`. Otherwise there is nothing to release: say so and stop.
3. The branch is not `main`. Otherwise propose `chore/release-X.Y.Z` and wait for a yes.

## Steps

1. **Old version:** the `VERSION ?=` line in `Makefile`.
2. **New version:** the one requested. If none was given, propose one from the entries under `[Unreleased]`, say why, and
   wait for a yes. The project uses Semantic Versioning; before 1.0.0 a breaking change raises the minor number.
   `git tag -l "vX.Y.Z"` must print nothing.
3. **Changelog:** put `## [X.Y.Z] - YYYY-MM-DD`, with today's date, above the current entries, and leave an empty
   `## [Unreleased]` above it. The heading must keep this form: the release workflow takes its notes from it.
   In the links at the bottom, make `[Unreleased]` compare from `vX.Y.Z` and add an `[X.Y.Z]` line that compares the old
   version with the new one.
4. **Version numbers:** run `grep -rnF "<old version>" Makefile README.md docs/*.md`. Read each line and change those that
   name the current version. Leave those that tell history, such as an upgrade note. Run it again and explain every line
   left.
5. **Test:** `dotnet test IntrusionSentinel.slnx`.
6. **Show** `git diff` and the test result.

## Stop here

Do not commit, tag or push. Give the person the next commands, with the version filled in:

Now, on the release branch:

```bash
git commit -am "chore: versione X.Y.Z"
```

Only after the pull request is merged. This publishes the release:

```bash
git switch main && git pull --ff-only && git tag vX.Y.Z && git push origin vX.Y.Z
```
