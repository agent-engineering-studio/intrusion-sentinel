using IntrusionSentinel.Core.Page;
using IntrusionSentinel.Server.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

public sealed class PageCommandTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("xrc-page-command-");
    private string Accounts => Path.Combine(_dir.FullName, "page-users");

    public void Dispose() => _dir.Delete(true);

    private (int Exit, string Output, string Error) Run(string input, params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = PageCommand.Run([.. args, "--file", Accounts], new StringReader(input), output, error, (_, _) => Task.FromResult<string?>(null));
        return (exit, output.ToString(), error.ToString());
    }

    private IReadOnlyList<PageAccount> Stored() => PageAccounts.Parse(File.ReadAllText(Accounts));

    [Fact]
    public void A_person_adds_an_administrator_and_a_viewer_and_sees_them_listed()
    {
        Assert.Equal(0, Run("la-password-di-anna\n", "add", "anna", "--admin").Exit);
        var marco = Run("la-password-di-marco\n", "add", "marco", "--viewer");
        Assert.Equal(0, marco.Exit);
        Assert.DoesNotContain("la-password-di-marco", marco.Output);

        var stored = Stored();
        Assert.Equal([("anna", "admin"), ("marco", "viewer")], stored.Select(a => (a.Name, a.Kind)));
        Assert.True(PageAccounts.Verify("la-password-di-anna", stored[0].Hash));
        Assert.DoesNotContain("la-password", File.ReadAllText(Accounts));
        Assert.Equal("anna\tadministrator\nmarco\tviewer\n", Run("", "list").Output.ReplaceLineEndings("\n"));
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(Accounts));
    }

    [Fact]
    public void A_password_the_command_made_is_shown_once_and_enters()
    {
        var made = Run("", "add", "anna", "--admin", "--generate");
        Assert.Equal(0, made.Exit);
        var password = made.Output.Split('\n').Single(l => l.StartsWith("password: ", StringComparison.Ordinal))["password: ".Length..].Trim();

        Assert.Equal(20, password.Length);
        Assert.True(PageAccounts.Verify(password, Stored()[0].Hash));
        Assert.DoesNotContain(password, Run("", "list").Output);
    }

    [Theory]
    [InlineData("corta\n", "add", "anna", "--admin")]
    [InlineData("", "add", "anna", "--admin")]
    [InlineData("una-password-lunga\n", "add", "anna rossi", "--admin")]
    [InlineData("una-password-lunga\n", "add", "anna:admin", "--viewer")]
    [InlineData("una-password-lunga\n", "password", "nessuno")]
    public void What_cannot_be_an_account_changes_nothing(string input, params string[] args)
    {
        var result = Run(input, args);
        Assert.Equal(1, result.Exit);
        Assert.False(File.Exists(Accounts));
        Assert.DoesNotContain("una-password-lunga", result.Error + result.Output);
    }

    [Theory]
    [InlineData("add", "anna")]
    [InlineData("add", "anna", "--root")]
    [InlineData("list", "extra", "--generate")]
    [InlineData("nonsense")]
    public void A_command_that_is_not_one_says_how_it_is_used(params string[] args) => Assert.Equal(2, Run("una-password-lunga\n", args).Exit);

    [Fact]
    public void A_name_is_one_account_whatever_its_capitals_and_a_new_password_replaces_the_old()
    {
        Run("la-prima-password\n", "add", "anna", "--admin");
        Assert.Equal(1, Run("un'altra-password\n", "add", "Anna", "--viewer").Exit);
        Assert.Equal(0, Run("la-seconda-password\n", "password", "ANNA").Exit);

        var anna = Assert.Single(Stored());
        Assert.Equal(("anna", "admin"), (anna.Name, anna.Kind));
        Assert.True(PageAccounts.Verify("la-seconda-password", anna.Hash));
        Assert.False(PageAccounts.Verify("la-prima-password", anna.Hash));
    }

    [Fact]
    public void An_account_is_removed_but_never_the_last_administrator()
    {
        Run("la-password-di-anna\n", "add", "anna", "--admin");
        Run("la-password-di-marco\n", "add", "marco", "--viewer");

        var last = Run("", "remove", "anna");
        Assert.Equal(1, last.Exit);
        Assert.Contains("only administrator", last.Error);
        Assert.Equal(0, Run("", "remove", "marco").Exit);
        Assert.Equal(1, Run("", "remove", "marco").Exit);
        Assert.Equal(["anna"], Stored().Select(a => a.Name));
    }

    [Fact]
    public void The_account_of_before_the_upgrade_becomes_an_administrator_with_the_same_password()
    {
        var old = Path.Combine(_dir.FullName, "htpasswd");
        File.WriteAllText(old, "admin:$apr1$Xk3pQ9aB$YJTapugd/dwfFbQ7UfvRF0\nbad name:$apr1$Xk3pQ9aB$YJTapugd/dwfFbQ7UfvRF0\nplain:in-clear\n");

        var adopted = Run("", "adopt", "--htpasswd", old);

        Assert.Equal(0, adopted.Exit);
        var admin = Assert.Single(Stored());
        Assert.True(admin.Admin);
        Assert.True(PageAccounts.Verify("Ferri-di-prova-2026", admin.Hash));
        Assert.Contains("old form", Run("", "list").Output);
    }

    [Fact]
    public void The_upgrade_never_replaces_an_account_a_person_set_since()
    {
        var old = Path.Combine(_dir.FullName, "htpasswd");
        File.WriteAllText(old, "admin:$apr1$Xk3pQ9aB$YJTapugd/dwfFbQ7UfvRF0\n");
        Run("la-password-di-anna\n", "add", "anna", "--admin");

        Assert.Equal(0, Run("", "adopt", "--htpasswd", old).Exit);
        Assert.Equal(["anna"], Stored().Select(a => a.Name));
    }

    [Fact]
    public void With_no_old_account_to_keep_the_upgrade_says_so()
    {
        Assert.Equal(1, Run("", "adopt", "--htpasswd", Path.Combine(_dir.FullName, "missing")).Exit);
        File.WriteAllText(Path.Combine(_dir.FullName, "htpasswd"), "admin:{SHA}not-kept\n");
        Assert.Equal(1, Run("", "adopt", "--htpasswd", Path.Combine(_dir.FullName, "htpasswd")).Exit);
        Assert.False(File.Exists(Accounts));
    }

    private const string Machine = "/subscriptions/00000000-0000-0000-0000-0000000000aa/resourceGroups/rg-example/providers/Microsoft.Compute/virtualMachines/vm-example";

    [Fact]
    public void The_values_of_the_entra_sign_in_are_checked_before_anything_is_asked()
    {
        var asked = 0;
        int Check(params string[] args) =>
            PageCommand.Run(["entra-check", .. args], new StringReader(""), new StringWriter(), new StringWriter(),
                (_, _) => { asked++; return Task.FromResult<string?>(null); });
        string[] good = ["--tenant", "11111111-1111-1111-1111-111111111111", "--client", "22222222-2222-2222-2222-222222222222", "--url", "https://sentinel.example:8471", "--machine", Machine];

        Assert.Equal(0, Check(good));
        Assert.Equal(1, asked);
        Assert.Equal(1, Check([.. good[..1], "not-an-id", .. good[2..]]));
        Assert.Equal(1, Check([.. good[..5], "http://sentinel.example:8471", .. good[6..]]));
        Assert.Equal(1, Check([.. good[..5], "https://sentinel.example/somewhere", .. good[6..]]));
        Assert.Equal(1, Check([.. good[..7], Machine + "/extensions/x"]));
        Assert.Equal(1, Check(good[..6]));
        Assert.Equal(2, Check([.. good, "extra"]));
        Assert.Equal(1, asked);
    }

    [Fact]
    public void A_check_that_fails_says_why_and_is_a_refusal()
    {
        var error = new StringWriter();
        var exit = PageCommand.Run(["entra-check", "--tenant", "11111111-1111-1111-1111-111111111111", "--client", "22222222-2222-2222-2222-222222222222",
                "--url", "https://sentinel.example", "--machine", Machine, "--identity", "33333333-3333-3333-3333-333333333333"],
            new StringReader(""), new StringWriter(), error, (o, _) => Task.FromResult<string?>($"the identity {o.IdentityClientId} may not read the roles"));

        Assert.Equal(1, exit);
        Assert.Contains("33333333-3333-3333-3333-333333333333 may not read", error.ToString());
    }
}
