# Implementation Plan: One MCP server for everything an installation watches

**Branch**: `015-one-mcp-server` | **Date**: 2026-12-31 | **Spec**: [spec.md](./spec.md)

## Summary

Each watch of a cloud already writes a file for the page's map. It now writes a second one beside it, its whole
report. The machine's own server reads those files and answers for every watch with two read-only tools:
`intrusion_cloud_alerts` and `intrusion_coverage`. No key of a watch is held and no cloud is asked. The published site
loses the paths of the watches.

## Technical Context

**Language/Version**: C# on .NET 10; bash for the site and the check | **Dependencies**: none new | **Storage**: one
file, `report.json`, in each watch's own state folder, written at every reading | **Testing**: xUnit; the real server
started in memory; the scripts' functions run with a stub of nginx | **Constraints**: the machine's server holds no key
of a watch; the tools only read

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. Two tools are added and both are read-only. Nothing writes to a watch, to its settings or to a cloud. A new tool needs a specification and a person's approval: this is it |
| II. Logs are untrusted | Pass. The text an attacker may have chosen keeps its mark, field by field, in the single answer. A file that is not what a watch writes gives nothing of its text |
| III. A test for every detection | No detection changes |
| IV. Defensive and lab-only | Pass. Nothing is sent anywhere: files of the machine are read |
| V. The core stays pure | Pass. `CloudWatches` puts the answer together from what it is given; the Server reads the files |
| VI. Documentation follows behaviour | Pass. `docs/azure/connect.md`, `docs/azure/architecture.md`, `docs/reference.md`, `CHANGELOG.md` |

For a person to approve, and approved on 2026-12-31: **a key that reads the machine reads every watch**, and the
paths of the watches leave the published site. This replaces what specification 012 decided.

## Decisions

1. **A file, not a call.** The machine's server does not call the watches: it would need their keys. It reads what
   each wrote, as the page's map already does for the places (`places.json`).
2. **What a watch writes**: its own report of the last 30 days, the cloud it reads, the time, and how often it reads
   (`CloudReportFile`). At most 1000 signals, the most serious first. Written at every reading, also a quiet one: the
   time of the file says that the watch is alive.
3. **A watch is found** by its state folder and, when it never started, by the name of its settings file. Only the
   name of that file is read. If the settings folder cannot be listed, the watches that started are still found.
4. **Four states**: `watching`; `stopped`, when the file is older than three readings and a quarter of an hour;
   `never`, set up and no file; `unreadable`, a file that is a link, too long, or not a report. A file older than 30
   days is a watch that was removed: not listed.
5. **Healthy** only when every watch is watching and each one's own report is healthy. The note says first what is
   not watching.
6. **Size**: with every watch at once, 50 signals each, the most serious first, and how many were left out; one watch
   by its id gives all it wrote.
7. **The cloud is a field**, `provider`, a name in lower-case letters. Only `azure` is written today. Nothing in the
   answer, the tools or the reader is made for Azure alone but the names of the folders, which are the watches' own.
8. **Coverage** is a tool of its own, `intrusion_coverage`: the machine's guardians with their status, each watch,
   and the clouds that have one. It says that a cloud not listed is not watched.
9. **Who reads**: the tools and `/api/cloud` are under the same rule as every reading of the machine's server.
10. **The site**: `mcp-site.sh` writes no path of a watch. A site this install wrote that has them loses them at the
    next run, with or without `MCP_ALLOW`: the lines are taken out, nginx tests the result, and the site that was
    there comes back if nginx refuses.
11. **`xrc-check`** counts the watches that run and wrote lately, reports as off one that runs and did not, and one
    path of a watch still in the site.

## Project Structure

```text
src/IntrusionSentinel.Core/Cloud/CloudWatches.cs (new), CloudReport.cs
src/IntrusionSentinel.Server/Cloud/CloudReportsReader.cs (new), CloudWatch.cs
src/IntrusionSentinel.Server/Tools/IntrusionTools.cs, RestApi.cs, Program.cs
deploy/linux/mcp-site.sh, install.sh, xrc-check
tests/IntrusionSentinel.Core.Tests/Cloud/CloudWatchesTests.cs (new), AzureModeTests.cs, CloudWatchTests.cs, McpSiteScriptTests.cs
docs/azure/connect.md, docs/azure/architecture.md, docs/reference.md, CHANGELOG.md
```

## What is not proven here

- **A real machine.** The tests start the real server in memory and give it files a test wrote. That the machine's
  service can read the watches' folders is known from the page's map; that it can list the settings folder is not.
- **No watch of Google Cloud or of AWS exists.** The answer takes one by its `provider`; nothing here reads those
  clouds.
