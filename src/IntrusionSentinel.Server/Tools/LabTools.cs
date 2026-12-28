using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using IntrusionSentinel.Core.LabTests;
using IntrusionSentinel.Server.LabTests;

namespace IntrusionSentinel.Server.Tools;

/// <summary>The lab's one tool, apart from <see cref="IntrusionTools"/> so that it exists only on a host with the lab marker
/// (<see cref="LabRegistration"/>). Read-only: it returns what the service already judged.</summary>
[McpServerToolType]
public sealed class LabTools(LabTestService tests)
{
    [McpServerTool(Name = "intrusion_lab_report", ReadOnly = true),
     Description(
        "Only on the Docker lab's test server: how its defences did in the attacks launched from the lab's console. Each test has one outcome, " +
        "computed by this server from its own logs: detected-and-blocked; detected-not-blocked (blockExpected false = the expected result, nothing to do); " +
        "missed-guardian-gap (gapGuardian was missing, stopped or unreadable); missed-rule-gap (every guardian worked and the toolkit's rules did not see it: " +
        "a job for the toolkit's developers, never a change of the server); inconclusive (see reason). actor says who acts. launched and seen count the attacks " +
        "(partial = some were not seen; only when countComparable), blocked those the web firewall refused one by one. " +
        "A nothing-to-detect run with a reason failed, and proves nothing. finding and fix name the open posture finding and the catalogue fix that would close the gap; " +
        "a finding with no fix has none in the catalogue. change compares with the latest earlier run that could be judged. A run is judged about 75 seconds after " +
        "it ends (state settling before). Explain the gaps to the person; propose a fix only if they ask, with intrusion_propose_fix: a person decides on the server. " +
        "Reading this changes nothing. It says nothing about any other server.")]
    public LabReportResult Report(
        [Description("Only this run (run-…, from an earlier answer). Null = the latest runs.")] string? runId = null,
        [Description("How many runs, newest first. Default 10, max 100. Ignored with runId.")] int? top = null)
    {
        // Not repeated in the message: it may be anything.
        if (runId is not null && !RunRecordReader.IsRunId(runId)) throw new McpException("runId is not valid: use one from this tool's own answer.");
        return tests.Report(runId, top ?? LabReport.DefaultTop) ?? throw new McpException("No such run: it was never recorded, or it is older than the runs kept.");
    }
}
