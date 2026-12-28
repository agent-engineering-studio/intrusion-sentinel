using System.Security.Cryptography;
using System.Text.Json;
using IntrusionSentinel.Core.Models;

namespace IntrusionSentinel.Core.LabTests;

/// <summary>
/// One thing a lab scenario should cause. <c>Signal</c>: <c>type:</c> and an <see cref="AttackType"/>, or <c>finding:</c> and the id
/// of a posture finding. <c>Needs</c>: the guardians that must work for it to be seen. <c>Blockers</c>: the guardians whose block
/// counts. <c>Count</c>: how the attacks seen are counted (<see cref="AttackCounter"/>). <c>Requires</c>: what the attack
/// needs from the server (<c>ssh-password</c>, <c>login</c>, <c>vpn</c>), or null. <c>Findings</c>: the posture findings that may
/// explain a gap, in order. <c>LoginFrom</c>: the address that must have logged in, when it is not the source.
/// </summary>
public sealed record TestExpectation(string Id, IReadOnlyList<string> Sources, string Signal, IReadOnlyList<string> Needs,
    IReadOnlyList<string> Blockers, bool BlockExpected, string Count, int Launched, string? Requires, IReadOnlyList<string> Findings,
    string? LoginFrom = null)
{
    public const string TypePrefix = "type:";
    public const string FindingPrefix = "finding:";

    /// <summary>The attack type expected, or null when the signal is a posture finding.</summary>
    public AttackType? Type => Signal.StartsWith(TypePrefix, StringComparison.Ordinal) && Enum.TryParse<AttackType>(Signal[TypePrefix.Length..], out var t) ? t : null;

    /// <summary>The posture finding expected, or null when the signal is an attack type.</summary>
    public string? Finding => Signal.StartsWith(FindingPrefix, StringComparison.Ordinal) ? Signal[FindingPrefix.Length..] : null;

    /// <summary>Every address the attacker acts from in this test.</summary>
    public IEnumerable<string> Actors => LoginFrom is null ? Sources : Sources.Append(LoginFrom);
}

/// <summary><c>Steps</c>: the scenarios a chained one runs, whose tests are theirs. <c>Sources</c>: with
/// <c>NothingToDetect</c>, where an unexpected signal would come from.</summary>
public sealed record ScenarioExpectation(string Scenario, bool NothingToDetect, IReadOnlyList<TestExpectation> Tests,
    IReadOnlyList<string>? Steps = null, IReadOnlyList<string>? Sources = null)
{
    public IEnumerable<string> AllSources => Tests.SelectMany(t => t.Actors).Concat(Sources ?? []).Distinct(StringComparer.Ordinal);
}

/// <summary>What each lab scenario should cause: the file the attacker's image and lab-01's image share
/// (<c>lab/attacker/expectations.json</c>). Pure: it receives the file's bytes.</summary>
public sealed class LabExpectations
{
    /// <summary>The guardians a test may name.</summary>
    public static readonly IReadOnlySet<string> Guardians = new HashSet<string>(StringComparer.Ordinal)
        { "sshd", "nginx", "ufw", "fail2ban", "crowdsec", "crowdsec-bouncer", "suricata", "falco", "modsecurity", "wireguard" };

    private static readonly HashSet<string?> Requirements = [null, "ssh-password", "login", "vpn"];
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly Dictionary<string, ScenarioExpectation> _byId;

    private LabExpectations(string version, IReadOnlyList<ScenarioExpectation> scenarios)
    {
        Version = version;
        Scenarios = scenarios;
        _byId = scenarios.ToDictionary(s => s.Scenario, StringComparer.Ordinal);
    }

    /// <summary>The file's SHA-256: a record written with another version is not judged.</summary>
    public string Version { get; }

    public IReadOnlyList<ScenarioExpectation> Scenarios { get; }

    public ScenarioExpectation? Find(string scenario) => _byId.GetValueOrDefault(scenario);

    /// <summary>The expectations, or null when the file is damaged or names something the toolkit does not know.</summary>
    public static LabExpectations? Parse(byte[] file)
    {
        try
        {
            var all = JsonSerializer.Deserialize<Shape>(file, Json)?.Scenarios;
            if (all is not { Count: > 0 } || !all.All(Valid) || all.Select(s => s.Scenario).Distinct(StringComparer.Ordinal).Count() != all.Count) return null;
            return new LabExpectations(Convert.ToHexString(SHA256.HashData(file)).ToLowerInvariant(), all);
        }
        catch (JsonException) { return null; }
    }

    /// <summary>One of the lab's three documentation networks (RFC 5737).</summary>
    public static bool IsLabAddress(string ip) =>
        System.Net.IPAddress.TryParse(ip, out var a) && a.ToString() == ip
        && (ip.StartsWith("198.51.100.", StringComparison.Ordinal) || ip.StartsWith("203.0.113.", StringComparison.Ordinal) || ip.StartsWith("192.0.2.", StringComparison.Ordinal));

    private static bool Valid(ScenarioExpectation s) =>
        s is { Scenario.Length: > 0, Tests: not null } && s.Tests.All(Valid)
        && (s.NothingToDetect ? s.Tests.Count == 0 && s.Sources is { Count: > 0 } && s.Sources.All(IsLabAddress) : s.Tests.Count > 0 || s.Steps is { Count: > 0 });

    private static bool Valid(TestExpectation t) =>
        t is { Id.Length: > 0, Sources.Count: > 0, Signal: not null, Needs.Count: > 0, Blockers: not null, Findings: not null, Launched: > 0 }
        && t.Actors.All(IsLabAddress) && (t.Type is not null || t.Finding is { Length: > 0 }) && t.Needs.Concat(t.Blockers).All(Guardians.Contains)
        && t.Count is AttackCounter.Web or AttackCounter.Ssh or AttackCounter.None && Requirements.Contains(t.Requires);

    private sealed record Shape(List<ScenarioExpectation>? Scenarios);
}
