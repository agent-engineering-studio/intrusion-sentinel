using IntrusionSentinel.Core.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

public sealed class SignInThrottleTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 30, 9, 0, 0, TimeSpan.Zero);

    [Fact]
    public void The_first_mistakes_cost_nothing_and_the_next_ones_make_the_person_wait_longer_each_time()
    {
        var throttle = new SignInThrottle();
        var now = Start;
        for (var i = 0; i < 4; i++) throttle.Failed("anna", "198.51.100.7", now);
        Assert.Equal(TimeSpan.Zero, throttle.Wait("anna", "198.51.100.7", now));

        throttle.Failed("anna", "198.51.100.7", now);
        Assert.Equal(TimeSpan.FromSeconds(30), throttle.Wait("anna", "198.51.100.7", now));
        Assert.Equal(TimeSpan.FromSeconds(10), throttle.Wait("anna", "198.51.100.7", now.AddSeconds(20)));
        Assert.Equal(TimeSpan.Zero, throttle.Wait("anna", "198.51.100.7", now.AddSeconds(31)));

        throttle.Failed("anna", "198.51.100.7", now.AddSeconds(31));
        Assert.Equal(TimeSpan.FromSeconds(60), throttle.Wait("anna", "198.51.100.7", now.AddSeconds(31)));
    }

    [Fact]
    public void The_wait_never_grows_past_its_limit()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < 60; i++) throttle.Failed("anna", "198.51.100.7", Start);
        Assert.Equal(SignInThrottle.LongestWait, throttle.Wait("anna", "198.51.100.7", Start));
    }

    [Fact]
    public void One_address_trying_many_accounts_is_slowed_down_and_so_is_one_account_tried_from_many_addresses()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < 5; i++) throttle.Failed("account" + i, "198.51.100.7", Start);
        Assert.True(throttle.Wait("another", "198.51.100.7", Start) > TimeSpan.Zero);
        Assert.Equal(TimeSpan.Zero, throttle.Wait("another", "203.0.113.9", Start));

        for (var i = 0; i < 5; i++) throttle.Failed("Anna", "203.0.113." + i, Start);
        Assert.True(throttle.Wait("anna", "192.0.2.50", Start) > TimeSpan.Zero);
    }

    [Fact]
    public void A_right_password_and_the_passing_of_time_clear_the_count()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < 4; i++) throttle.Failed("anna", "198.51.100.7", Start);
        throttle.Succeeded("anna", "198.51.100.7");
        throttle.Failed("anna", "198.51.100.7", Start);
        Assert.Equal(TimeSpan.Zero, throttle.Wait("anna", "198.51.100.7", Start));

        for (var i = 0; i < 9; i++) throttle.Failed("marco", "198.51.100.8", Start);
        Assert.Equal(TimeSpan.Zero, throttle.Wait("marco", "198.51.100.8", Start + SignInThrottle.Window + TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public void Invented_names_cannot_fill_the_table_to_stop_the_counting()
    {
        var throttle = new SignInThrottle(maxEntries: 100);
        for (var i = 0; i < 5; i++) throttle.Failed("anna", "198.51.100.7", Start.AddMinutes(1));
        for (var i = 0; i < 400; i++) throttle.Failed("invented" + i, "203.0.113." + (i % 250), Start);

        // Anna's five mistakes are still counted: the invented names, older, went first.
        Assert.True(throttle.Wait("anna", "192.0.2.77", Start.AddMinutes(1)) > TimeSpan.Zero);
    }
}
