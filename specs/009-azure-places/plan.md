# Implementation Plan: The attempts on the application on Azure, on the map

**Branch**: `009-azure-places` | **Date**: 2026-12-30 | **Spec**: [spec.md](./spec.md)

## Summary

Each watch of Azure writes, at each round, a file with the places of its signals and nothing else. The service of the
page reads the files of the watches of its machine and gives them to the page as one answer. The page draws them as a
second layer of its map and as a list.

## Technical Context

**Language/Version**: C# on .NET 10, KQL, the page's own JavaScript | **Dependencies**: none new | **Storage**: one file
for each watch, next to its state | **Testing**: xUnit; the query engine for the queries; the page's script checked by a
parser and its placing run on sample places

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No tool, no action. One GET, read-only, on the service of the page |
| II. Logs are untrusted | Pass. A place carries only what the rules wrote and the log's own geography. An address is parsed and written again by the program; a country and a city are letters only. The file of a watch is checked again by the service that reads it |
| III. A test for every detection | Not a detection. The mapping has tests with documentation addresses |
| IV. Defensive and lab-only | Pass. Nothing is contacted |
| V. The core stays pure | Pass. `CloudPlaces` has no I/O; the file is read and written in Server |
| VI. Documentation follows behaviour | Pass. `docs/azure.md`, `docs/reference.md`, `CHANGELOG.md` |

## Decisions

- **A file, not a call.** The service of the page holds no key of a watch, and a watch gets no new way in. The watch
  already writes its state in a folder the page's service can read (same user); the hiding between the two services
  stays as it is in the other direction. The file carries places only (FR-014), so what the page's service can show is
  bounded by what the watch chose to write.
- **A watch is found by its folder** (`intrusion-sentinel-azure`, `intrusion-sentinel-azure-<name>`): a watch added
  later is shown without a change (FR-011).
- **A file older than 20 minutes is a watch that does not answer**, and its places are not shown: an old map must not
  look like today's (FR-010, SC-004).
- **The position of an address comes from the query itself** (`geo_info_from_ip_address`), so that no address read from
  a log is ever placed in a query. The rule keeps it in the signal; nothing else is asked.
- **The position of a wide place is found by the page**, from the cities and the outlines it already holds (FR-006): the
  city, then the middle of the largest outline of the country, then nothing.
- **The route is public as the rest of the map** (FR-013): the package's nginx serves it with `summary`, `banned` and
  `site`. A machine whose nginx site was written by an older package asks for the password there, and the page then
  shows nothing of Azure until the install is run again.
- **The count of a refused login is the signal's**, on every address of it: the audit's count by address is not kept.
  The page says "on the server, from all the addresses".

- **Without the page's password the answer says less** (safety review): the watch's folder name in place of the name a
  person gave it, the number of sources not watched in place of their names, no address inside a network. The package's
  nginx already marks the public routes with a header; the route reads it.
- **A refresh that fails takes the marks away** (safety review), and the page says that the places are not updated.
- **The route is asked without the browser's own credentials**, so that a machine whose nginx site is older, where the
  route asks for a password, never opens a sign-in window on the public map.
- **A city is taken only inside the outline of its country** (safety review): a name alone is on more than one continent.
- **The file is read as a regular file, up to its limit, at most once every ten seconds** (safety review).

## Not done, and said

- An address of the organisation that is on the internet (the office, the application's own way out) is still shown
  on the public map when it is refused: the watch has no list of them for these rules.
- Whether a caller can choose the country, the city or the address the application's log records is not verified.

- The page was not opened in a browser with places: its script is parsed and its placing is run on sample places.
- `geo_info_from_ip_address` was not run on a real workspace. Without it an address has no position and is in the list.
- The file of places the machine holds for its own attackers (FR-005, second way) is not used: the query gives the
  position.
