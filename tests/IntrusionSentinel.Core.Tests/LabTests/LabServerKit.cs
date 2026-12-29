using Microsoft.Extensions.Logging;
using IntrusionSentinel.Core.Guard;
using IntrusionSentinel.Core.LabTests;
using IntrusionSentinel.Core.Simulation;
using IntrusionSentinel.Server.LabTests;

namespace IntrusionSentinel.Core.Tests.LabTests;

/// <summary>The lab's service on a temporary folder, with a clock the test moves and a server the test makes up.</summary>
internal sealed class LabServerKit : IDisposable
{
    public string Dir { get; } = Directory.CreateTempSubdirectory("lab-tests-").FullName;
    public LabTestKit Host { get; } = new();
    public Clock Time { get; } = new() { Now = LabTestKit.At(0) };
    public Lines Log { get; } = new();
    public LabTestOptions Options { get; }
    public LabTestStore Store { get; private set; }
    public LabTestService Service { get; private set; }

    public LabServerKit()
    {
        Options = new LabTestOptions { RecordPath = Path.Combine(Dir, "runs.jsonl"), ExpectationsPath = LabTestKit.ExpectationsPath, StatePath = Path.Combine(Dir, "state", "lab-tests.json") };
        Restart();
    }

    [System.Diagnostics.CodeAnalysis.MemberNotNull(nameof(Store), nameof(Service))]
    public void Restart()
    {
        Store = new LabTestStore(Options, new Logger<LabTestStore>(Log));
        Service = new LabTestService(Options, "lab-01", now => new SimulatedHostInspector().Inspect(now),
            // The guardians come from the kit: here the reading, the timing and the saving are under test.
            (_, window, _) => new LabEvidence(Host.Events, p => Host.TypesIn(p), _ => Host.OpenFindings, Host.Vpn, Host.Guardians),
            Store, Time, new Logger<LabTestService>(Log));
    }

    public void Record(params string[] lines) => File.AppendAllText(Options.RecordPath, string.Concat(lines.Select(l => l + "\n")));

    public int RoundAt(double seconds)
    {
        Time.Now = LabTestKit.At(seconds);
        return Service.RunOnce();
    }

    public void Dispose() => Directory.Delete(Dir, recursive: true);

    internal sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; }
        public override DateTimeOffset GetUtcNow() => Now;
    }

    internal sealed class Lines : ILoggerFactory, ILogger
    {
        public List<string> All { get; } = [];
        public ILogger CreateLogger(string categoryName) => this;
        public void AddProvider(ILoggerProvider provider) { }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => All.Add(formatter(state, exception));
        public void Dispose() { }
    }
}
