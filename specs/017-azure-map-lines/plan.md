# Implementation Plan: Lines from the attempts on Azure to the application, and cities in their place

**Branch**: `017-azure-map-lines` | **Date**: 2027-01-01 | **Spec**: [spec.md](./spec.md)

## Summary

The watch of Azure reads two more columns of the request log: the state, and the name of the component that answered.
It keeps them beside each signal, outside what an agent reads. It turns the components into the regions a person named
and writes only regions in the file for the page. The service of the page checks the regions, finds the position of each
city in a table that ships with the program, and the page draws markers and lines. A command on the machine sets the
regions, and the guided setup proposes them.

## Technical Context

**Language/Version**: C# on .NET 10, KQL, bash, the page's own JavaScript | **Dependencies**: none new; one data file,
GeoNames (CC BY 4.0) | **Storage**: the watch's state and `places.json`, each with new optional fields | **Testing**:
xUnit; the KQL parser for the queries; the query engine in CI; the stand-in of `az` for the setup

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool, no action. One command for a person, root on the machine, as `azure origins` |
| II. Logs are untrusted | Pass. A state passes the same cleaner as a city. A component is only compared, and never leaves the watch. The page's service looks each region up again in the fixed table |
| III. A test for every detection | Not a detection. The queries of two rules return two more columns: what they report must not change, and a test says so |
| IV. Defensive and lab-only | Pass. Nothing is contacted at run time. The data file is prepared once by a person |
| V. The core stays pure | Pass. Core parses lines and looks up; Server reads the embedded file and the settings |
| VI. Documentation follows behaviour | Pass. `docs/azure/connect.md`, `docs/reference.md`, `NOTICE`, `CHANGELOG.md` |

## Research

- `AppRequests` has `ClientStateOrProvince` and `AppRoleName` (Microsoft's table reference, read on 2027-01-01). Whether
  a given workspace fills them was not checked.
- The role name is set by the application's telemetry library. It is often the resource's name and a person can change
  it: some of Microsoft's libraries take it from `service.name`, or from the Application Insights resource. So the setup
  compares the names **in the log** with the resources, and the check names those that match no region.
- The page's own list has 243 cities, with no country. It stays for the labels and no longer places a city.

## Decisions

- **The city is found by the service, not by the page.** It can then be tested, and the page does not download the table.
  The middle of a country stays in the page, which holds the outlines.
- **The state counts also for a name that does not repeat.** The table does not hold every village. When the log gives a
  state the table knows in that country and the city is in another, the city is not used.
- **The pairs of state and component are a field of the signal, not details.** Details go to the agent's report, which must not change.
- **Readings add up.** A signal is read many times: its states and components are the union of the readings, up to a
  limit. Two states for one place are two places (see the corrections below).
- **A place carries the positions of its regions**, each one also among the regions of its watch: two watches may have
  the same name, so the page never matches by name.
- **The application's marker never covers the machine's.** Both can be in one region. While the two would touch on the screen
  the marker is drawn beside it, at a fixed distance in pixels, and the lines end there (FR-010).
- **The setup proposes only what the watch's log names.** A subscription holds other applications too, and their regions
  have no place on this map.
- **A region written wrong by hand stops the start**, as a wrong origin does. The command never writes one.
- **The position data**: GeoNames `cities1000`, reduced by a script kept beside it: every city from 50,000 people, the
  five largest of each country, the named data-centre towns, and every other place of the same name in the same country,
  so that a repeated name is known to repeat. Natural Earth has no small towns. Agents do not reach outside hosts here:
  **a person downloads the source files**, once.

## Contract

In Core, namespace `IntrusionSentinel.Core.Cloud`:

```csharp
// CloudRegions.cs
public sealed record CloudRegion(string Name, IReadOnlyList<string> Components) { public string Text { get; } } // "italynorth:web-one,sql-one" or "italynorth"
public static class CloudRegions
{
    public const int Max = 10;             // regions of a watch
    public const int MaxComponents = 50;   // components of a region
    public static bool TryParse(string? text, out CloudRegion region, out string problem);
    public static string? Problem(IReadOnlyList<CloudRegion> regions);                       // null when the whole set is valid
    public static IReadOnlyList<string> Of(IReadOnlyList<CloudRegion> regions, IEnumerable<string> components); // names, in the order of the setting
    public static bool IsComponent(string? text); // 1 to 100 letters, digits, space . _ - / [ ] ( )
}
public sealed record CloudRegionView(string Region, string City, string Country, double Lat, double Lon);

// CloudCities.cs: lines "country<TAB>state<TAB>city<TAB>lat<TAB>lon"
public sealed class CloudCities
{
    public static readonly CloudCities None;
    public static CloudCities Parse(IEnumerable<string> lines);
    public (double Lat, double Lon)? Find(string? country, string? state, string? city);
}

// CloudSignal:      IReadOnlyList<CloudOrigin>? Origins { get; init; }   // CloudOrigin(State, Component, Last)
// CloudPlace:       string? State = null, IReadOnlyList<string>? Regions = null              (last, optional)
// CloudPlacesFile:  IReadOnlyList<string>? Regions = null                                    (last, optional)
// CloudPlaceView:   string? State = null, IReadOnlyList<CloudRegionView>? Regions = null     (last, optional)
// CloudWatchView:   IReadOnlyList<CloudRegionView>? Regions = null                           (last, optional)
// CloudPlaces.Build(state, sources, now, limits, name, IReadOnlyList<CloudRegion>? regions = null)
// CloudPlaces.Of(signal, IReadOnlyList<CloudRegion>? regions = null)
// CloudPlaces.ForPage(watches, now, hours, publicView = false, CloudCities? cities = null)
// CloudQueries.Components(source): app-insights and sql-audit, one column "component"
```

- The queries `exploring` and `injection` return one more column, `origins`: pairs `state~component` joined with `|`.
- A wide place whose city is found has `Lat` and `Lon` in the view. Without them the page uses the middle of the country.
- Country, state and city are compared without case, accents or the difference between "Saint" and "St.".
- In the answer a list of regions is empty, never null. `Untrusted` gains `places[].state`.

In Server:

- Setting `Azure:Regions`, a list: lines `Azure__Regions__N=<region>[:<component>,<component>…]`.
- `azure regions list` prints one entry a line. `azure regions set [<entry>…]` replaces them all, and reads them on the
  input when none is given. `azure regions remove <region>…` takes regions away. Each takes `--instance` or `--env-file`.
  A refusal writes nothing, says why and exits 1. Done: `regions<TAB>n<TAB>was<TAB>m`, then how to restart the watch.
- `azure regions propose --inventory <file>` reads `location<TAB>name` lines and the components of the log, and writes
  nothing. It prints `region<TAB><entry>`, `unplaced<TAB><component>` and `twice<TAB><component>`, at most 40 lines. With
  one region its entry has no components.
- `azure check`, with more than one region, prints `NO LINE <component>: in no region …` and keeps its exit code.

## Corrected after the reviews

- Two states for one place are two cities of one name. The queries return pairs of state and component (`origins`), kept
  beside the signal (`CloudSignal.Origins`, at most 60, each with its last time; they replace `States` and `Components`).
  `CloudPlaces.Of` makes one place for each state, with the regions of what was tried from there. Key, level and count of
  the signal do not change, so the count is of all the states (`Together`) and the page says it. The attempts without a
  state beside two or more states are a place whose city is not used (`CityUnsure`).
- Without a city there is no name that repeats: one place, whatever the states. Of several states, one that the table does
  not know, or that cannot be shown, is put on no city.
- A city far larger than the places of its name in its state is alone in the table, and every capital is in it. A place
  whose people GeoNames does not know is hidden only by a seat of a higher rank.
- The check names at most ten components in no region, then says how many more.
- When the page's service stops answering, what it had said is forgotten: no zoom or switch draws it again.
- The region's mark stands beside the machine's while the two would touch on the screen, not within a distance in degrees.
- `xrc-check` shows the `NO LINE` lines of the check.
- A mark whose component is in no region says so (`CloudPlaceView.RegionUnknown`).
- The states and components of a place are those of the whole window, not of its worst hour.
- With one region every attempt has a line to it: the setup says so before its question, and so does the command.
- A question that fails, or an answer that was cut, is said as that and not as "nothing found".
- `cities.tsv` is required by the build: without it every place whose address is hidden would be in the middle of its country.
  A few cities are also in it by the English name a log uses; its states keep their accents, which the lookup folds.
- An attempt from the region's own city stands above the region's mark, at the same distance on the screen at every zoom.
- `azure regions set` with no entry and an empty input is refused: it would have taken every region away.
- A source whose components cannot be read is named, by the check (`NO LINE ?`) and by the proposal (`note`).

## Abuse cases and their tests

| Case | Test |
|---|---|
| AC-001 state with markup, an instruction or a long text | `CloudPlacesTests` |
| AC-002 file with an unknown region or coordinates | `CloudPlacesTests` |
| AC-003 component named like a region, or hostile | `CloudPlacesTests`, `CloudRegionsTests` |
| AC-004 same city name in another country | `CloudCitiesTests` |
| AC-005 resource name with a quote, a line break or a command | `AzureSetupScriptTests`, `AzureRegionsCommandTests` |

## Project Structure

```text
src/IntrusionSentinel.Core/Cloud/     CloudRegions.cs, CloudCities.cs (new); CloudPlaces, CloudQueries, CloudRules, CloudState
src/IntrusionSentinel.Server/Cloud/   AzureOptions, AzureEnvFile, AzureSetupCommand, AzureCommand, CloudWatch, AzurePlacesReader
src/IntrusionSentinel.Server/Data/    cities.tsv, make-cities.py (new)
src/IntrusionSentinel.Server/wwwroot/index.html
deploy/azure/setup.sh
```
