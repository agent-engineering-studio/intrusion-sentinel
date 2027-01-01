using IntrusionSentinel.Core.Analysis;
using IntrusionSentinel.Core.Audit;
using IntrusionSentinel.Core.Guard;

namespace IntrusionSentinel.Core.Sources;

/// <summary>
/// What the toolkit's installer recorded about its own work on the host, as root: when it ran
/// (<see cref="MaintenanceWindows"/>), which files it wrote (<see cref="ManagedFiles"/>) and what it did with the guardians
/// (<see cref="GuardianRecords"/>). Missing or unreadable
/// records are empty: the analysis is then the same as without them.
/// </summary>
public interface IToolkitRecords
{
    MaintenanceWindows Maintenance();

    ManagedFiles Managed();

    /// <summary>What the installer did with the guardians and which ones a person left out.</summary>
    GuardianRecords Guardians() => GuardianRecords.None;

    /// <summary>The ids of the watches of a cloud that were set up on this machine (<c>default</c> for the first), as the
    /// installer listed them; null when it kept no list.</summary>
    IReadOnlyList<string>? CloudWatches() => null;
}

/// <summary>No records: a simulated host, a collector, a test.</summary>
public sealed class NoToolkitRecords : IToolkitRecords
{
    public static readonly NoToolkitRecords Instance = new();

    public MaintenanceWindows Maintenance() => MaintenanceWindows.None;

    public ManagedFiles Managed() => ManagedFiles.None;
}
