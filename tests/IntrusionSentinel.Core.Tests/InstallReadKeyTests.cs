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
        "ApiKeys__Keys__10__Id=my-platform\nApiKeys__Keys__10__Hash=dddd\nApiKeys__Keys__10__Roles__0=query\n";

    [Fact]
    public void A_read_key_gets_the_role_that_only_reads_and_never_the_place_of_another_key()
    {
        // The only role the option writes is query; the propose key (1) and the old act key (2) keep their numbers.
        Assert.Contains("\"ApiKeys__Keys__${N}__Roles__0=query\"", Script);
        Assert.Contains("[[ -n \"$N\" && $N -ge 3 ]] || N=\"$(free_key_index)\"", Script);
        Assert.Contains("if [[ -n \"$N\" && $N -ge 3 ]]; then\n    set_key_lines \"ApiKeys__Keys__${N}__\"", Script);
        // The clear key is forgotten before anything is written, and a copy of a stored key is refused.
        Assert.True(Script.IndexOf("unset RKEY", StringComparison.Ordinal) < Script.IndexOf("hash_in_use \"$RHASH\" \"$N\" &&", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("key_index siem", "3")]
    [InlineData("key_index my-platform", "10")]
    [InlineData("key_index nobody", "")]
    [InlineData("key_index sie", "")]                      // an id is matched whole
    [InlineData("free_key_index", "4")]                    // never 1 or 2
    [InlineData("valid_key_id my-platform && echo yes", "yes")]
    [InlineData("valid_key_id propose || echo no", "no")]
    [InlineData("valid_key_id dashboard || echo no", "no")]
    [InlineData("valid_key_id platform || echo no", "no")]
    [InlineData("valid_key_id 'a b' || echo no", "no")]
    [InlineData("valid_key_id 'x.*' || echo no", "no")]    // nothing that a pattern would read
    [InlineData("valid_key_id Siem || echo no", "no")]
    [InlineData("hash_in_use aaaa 4 && echo yes", "yes")]  // the main key
    [InlineData("hash_in_use bbbb 4 && echo yes", "yes")]  // the propose key
    [InlineData("hash_in_use cccc 3 || echo no", "no")]    // the same key given again for the same id
    [InlineData("hash_in_use eeee 4 || echo no", "no")]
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
