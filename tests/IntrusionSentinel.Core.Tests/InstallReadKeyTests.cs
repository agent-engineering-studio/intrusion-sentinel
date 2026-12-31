using Xunit;

namespace IntrusionSentinel.Core.Tests;

/// <summary>install.sh (bash), the read keys of other programs (<c>--read-key</c>, <c>--remove-key</c>): read as text,
/// and its small functions run on a file of this test.</summary>
public sealed class InstallReadKeyTests
{
    private static readonly string Script = File.ReadAllText(RepoFile("deploy", "linux", "install.sh"));

    private const string Env =
        "ApiKeys__Hash=aaaa\n" +
        "ApiKeys__Keys__1__Id=propose\nApiKeys__Keys__1__Hash=bbbb\nApiKeys__Keys__1__Roles__0=propose\n" +
        "ApiKeys__Keys__3__Id=siem\nApiKeys__Keys__3__Hash=cccc\nApiKeys__Keys__3__Roles__0=query\n" +
        "ApiKeys__Keys__10__Id=my-platform\nApiKeys__Keys__10__Hash=dddd\nApiKeys__Keys__10__Roles__0=query\n" +
        "ApiKeys__Keys__0__Id=by-hand\nApiKeys__Keys__0__Hash=FFFF  \n" +
        "ApiKeys__Keys__4__Id=twice\nApiKeys__Keys__4__Hash=9999\nApiKeys__Keys__2__Id=twice\n" +
        "Page__KeyId=portal\n";

    [Fact]
    public void A_read_key_gets_the_role_that_only_reads_and_never_the_place_of_another_key()
    {
        // The only role the option writes is query; a key that exists keeps its other lines (a tenant written by hand).
        Assert.Contains("\"ApiKeys__Keys__${N}__Roles__0=query\"", Script);
        Assert.DoesNotContain("Roles__0=propose\" \"ApiKeys__Keys__${N}", Script);
        Assert.Contains("set_key_lines \"ApiKeys__Keys__${N}__Hash=\" \"ApiKeys__Keys__${N}__Hash=$RHASH\"", Script);
        // Asked, checked and forgotten before the host changes; checked again before the first line is written.
        var asked = Script.IndexOf("read -rsp \"Read key for $READ_KEY", StringComparison.Ordinal);
        var forgotten = Script.IndexOf("unset RKEY", StringComparison.Ordinal);
        var changes = Script.IndexOf("maintenance_mark start", StringComparison.Ordinal);
        var again = Script.IndexOf("# Again, now that this run's main and propose keys are written.", StringComparison.Ordinal);
        var removed = Script.IndexOf("set_key_lines \"ApiKeys__Keys__${N}__\"\n    echo \"read key $REMOVE_KEY: removed", StringComparison.Ordinal);
        Assert.True(asked > 0 && asked < forgotten && forgotten < changes && changes < again && again < removed, "asked, forgotten, then changes; checked again before a removal");
        // The variable does not stay in the environment of what the install starts, and an --env-file may carry it.
        Assert.Contains("export -n INTRUSION_MCP_READ_KEY 2>/dev/null || true; unset INTRUSION_MCP_READ_KEY", Script);
        Assert.Contains("INTRUSION_MCP_(API_KEY|API_KEY_HASH|PROPOSE_KEY|READ_KEY)", Script);
    }

    [Theory]
    [InlineData("key_index siem", "3")]
    [InlineData("key_index my-platform", "10")]
    [InlineData("key_index nobody", "")]
    [InlineData("key_index sie", "")]                      // an id is matched whole
    [InlineData("free_key_index", "5")]                    // never 1 or 2
    [InlineData("key_index by-hand", "")]                  // a key below 3 is never a read key
    [InlineData("low_key_index by-hand", "0")]
    [InlineData("low_key_index siem", "")]
    [InlineData("key_index twice", "4")]
    [InlineData("low_key_index twice", "2")]
    [InlineData("valid_key_id portal || echo no", "no")]   // the page's key, when its id was changed
    [InlineData("hash_in_use ffff 5 && echo yes", "yes")]  // any case, spaces at the end
    [InlineData("hash_in_use 1234 5 && echo yes", "yes")]  // the page's key, in its own file
    [InlineData("valid_key_id my-platform && echo yes", "yes")]
    [InlineData("valid_key_id propose || echo no", "no")]
    [InlineData("valid_key_id dashboard || echo no", "no")]
    [InlineData("valid_key_id platform || echo no", "no")]
    [InlineData("valid_key_id 'a b' || echo no", "no")]
    [InlineData("valid_key_id 'x.*' || echo no", "no")]    // nothing that a pattern would read
    [InlineData("valid_key_id Siem || echo no", "no")]
    [InlineData("hash_in_use aaaa 5 && echo yes", "yes")]  // the main key
    [InlineData("hash_in_use bbbb 5 && echo yes", "yes")]  // the propose key
    [InlineData("hash_in_use cccc 3 || echo no", "no")]    // the same key given again for the same id
    [InlineData("hash_in_use eeee 5 || echo no", "no")]
    public void The_functions_answer(string call, string expected)
    {
        if (OperatingSystem.IsWindows() || !File.Exists("/bin/bash")) return;
        var begin = Script.IndexOf("# read-keys: begin", StringComparison.Ordinal);
        var end = Script.IndexOf("# read-keys: end", StringComparison.Ordinal);
        Assert.True(begin > 0 && end > begin);
        var dir = Directory.CreateTempSubdirectory("xrc-read-key-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "env"), Env);
            File.WriteAllText(Path.Combine(dir.FullName, "dashboard.env"), "ApiKeys__Keys__0__Id=dashboard\nApiKeys__Keys__0__Hash=1234\n");
            var run = Path.Combine(dir.FullName, "run.sh");
            File.WriteAllText(run, "set -euo pipefail\n" + Script[begin..end] + $"\nETC_DIR='{dir.FullName}'\n{call}\n");
            var psi = new System.Diagnostics.ProcessStartInfo("/bin/bash", [run]) { RedirectStandardError = true, RedirectStandardOutput = true };
            using var p = System.Diagnostics.Process.Start(psi)!;
            var said = p.StandardOutput.ReadToEnd().Trim();
            var error = p.StandardError.ReadToEnd();
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, error);
            Assert.Equal(expected, said);
        }
        finally { dir.Delete(true); }
    }

    private static string RepoFile(params string[] parts)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            var candidate = Path.Combine([dir, .. parts]);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException($"{Path.Combine(parts)} not found in any parent of {AppContext.BaseDirectory}");
    }
}
