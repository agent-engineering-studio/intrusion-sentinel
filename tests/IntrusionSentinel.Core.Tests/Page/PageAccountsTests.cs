using IntrusionSentinel.Core.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

public sealed class PageAccountsTests
{
    // Made with: printf '<password>' | openssl passwd -apr1 -salt <salt> -stdin
    [Theory]
    [InlineData("Ferri-di-prova-2026", "$apr1$Xk3pQ9aB$YJTapugd/dwfFbQ7UfvRF0")]
    [InlineData("a", "$apr1$s$EpqI6uEp3OR4bun9kSXHW/")]
    [InlineData("una password molto lunga, oltre sedici byte", "$apr1$abcdefgh$rPVs7cBjd8c5dcAhaO.gB1")]
    public void The_password_of_before_the_upgrade_still_enters(string password, string hash)
    {
        Assert.True(Apr1.Verify(password, hash));
        Assert.True(PageAccounts.Verify(password, hash));
        Assert.False(PageAccounts.Verify(password + "x", hash));
        Assert.True(PageAccounts.IsOld(hash));
    }

    [Theory]
    [InlineData("")]
    [InlineData("$apr1$")]
    [InlineData("$apr1$toolongsalt9$YJTapugd/dwfFbQ7UfvRF0")]
    [InlineData("$apr1$Xk3pQ9aB")]
    [InlineData("$1$Xk3pQ9aB$YJTapugd/dwfFbQ7UfvRF0")]
    public void What_is_not_an_old_hash_matches_nothing(string hash) => Assert.False(Apr1.Verify("Ferri-di-prova-2026", hash));

    [Fact]
    public void A_new_password_is_kept_as_a_salted_hash_and_never_in_clear()
    {
        var one = PageAccounts.Hash("una-password-lunga");
        var two = PageAccounts.Hash("una-password-lunga");

        Assert.StartsWith("pbkdf2-sha256$210000$", one);
        Assert.NotEqual(one, two);
        Assert.DoesNotContain("una-password-lunga", one);
        Assert.True(PageAccounts.Verify("una-password-lunga", one));
        Assert.True(PageAccounts.Verify("una-password-lunga", two));
        Assert.False(PageAccounts.Verify("una-password-lungA", one));
        Assert.False(PageAccounts.IsOld(one));
    }

    [Theory]
    [InlineData("pbkdf2-sha256$0$AAAA$AAAA")]
    [InlineData("pbkdf2-sha256$99999999$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("pbkdf2-sha256$1000$not base64$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    [InlineData("pbkdf2-sha256$1000$AAAAAAAAAAAAAAAAAAAAAA==$AAAA")]
    [InlineData("plain")]
    public void A_hash_that_is_not_understood_lets_nobody_in(string hash) => Assert.False(PageAccounts.Verify("anything-at-all", hash));

    [Fact]
    public void The_file_gives_the_accounts_and_leaves_out_what_it_does_not_understand()
    {
        var hash = PageAccounts.Hash("una-password-lunga");
        var text = $"""
            # a comment
            anna:admin:{hash}
            marco:viewer:$apr1$Xk3pQ9aB$YJTapugd/dwfFbQ7UfvRF0

            Anna:viewer:{hash}
            luca:root:{hash}
            bad name:admin:{hash}
            sara:admin:in-clear
            only:two
            """;

        var accounts = PageAccounts.Parse(text);

        Assert.Equal(["anna", "marco"], accounts.Select(a => a.Name));
        Assert.True(accounts[0].Admin);
        Assert.False(accounts[1].Admin);
        Assert.Equal("anna", PageAccounts.Find(accounts, "ANNA")?.Name);
        Assert.Null(PageAccounts.Find(accounts, "luca"));
        Assert.Equal(accounts, PageAccounts.Parse(PageAccounts.Write(accounts)));
    }

    [Theory]
    [InlineData("anna", true)]
    [InlineData("anna.rossi@example.org", true)]
    [InlineData("", false)]
    [InlineData("anna rossi", false)]
    [InlineData("anna:admin", false)]
    [InlineData("anna\nroot", false)]
    [InlineData("<script>", false)]
    public void A_name_holds_only_what_the_file_and_the_log_can_show(string name, bool ok) => Assert.Equal(ok, PageAccounts.IsName(name));

    [Theory]
    [InlineData("corta", false)]
    [InlineData("dieci-lett", true)]
    [InlineData("con\tun tab lungo", false)]
    [InlineData("", false)]
    public void A_password_must_be_long_enough_and_typeable(string password, bool ok) =>
        Assert.Equal(ok, PageAccounts.PasswordProblem(password) is null);
}
