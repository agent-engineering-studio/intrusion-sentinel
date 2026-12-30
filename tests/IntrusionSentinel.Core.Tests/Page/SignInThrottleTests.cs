using IntrusionSentinel.Core.Page;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Page;

public sealed class SignInThrottleTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 30, 9, 0, 0, TimeSpan.Zero);

    private static void Wrong(SignInThrottle throttle, string account, string address, DateTimeOffset now, int times = 1)
    {
        for (var i = 0; i < times; i++) Assert.Equal(TimeSpan.Zero, throttle.Begin(account, address, now));
    }

    [Fact]
    public void The_first_mistakes_cost_nothing_and_the_next_ones_make_the_person_wait_longer_each_time()
    {
        var throttle = new SignInThrottle();
        Wrong(throttle, "anna", "198.51.100.7", Start, 5);

        Assert.Equal(TimeSpan.FromSeconds(30), throttle.Begin("anna", "198.51.100.7", Start));
        Assert.Equal(TimeSpan.FromSeconds(10), throttle.Begin("anna", "198.51.100.7", Start.AddSeconds(20)));
        Wrong(throttle, "anna", "198.51.100.7", Start.AddSeconds(31));
        Assert.Equal(TimeSpan.FromSeconds(60), throttle.Begin("anna", "198.51.100.7", Start.AddSeconds(31)));
    }

    [Fact]
    public void A_try_that_has_to_wait_is_not_counted_so_waiting_is_enough()
    {
        var throttle = new SignInThrottle();
        Wrong(throttle, "anna", "198.51.100.7", Start, 5);
        for (var i = 0; i < 50; i++) Assert.True(throttle.Begin("anna", "198.51.100.7", Start.AddSeconds(1)) > TimeSpan.Zero);

        Assert.Equal(TimeSpan.Zero, throttle.Begin("anna", "198.51.100.7", Start.AddSeconds(31)));
    }

    [Fact]
    public void Guesses_sent_all_at_once_are_counted_one_by_one()
    {
        var throttle = new SignInThrottle();
        var looked = 0;
        Parallel.For(0, 200, _ => { if (throttle.Begin("anna", "198.51.100.7", Start) == TimeSpan.Zero) Interlocked.Increment(ref looked); });

        Assert.Equal(SignInThrottle.Free, looked);
    }

    [Fact]
    public void The_wait_never_grows_past_its_limit()
    {
        var throttle = new SignInThrottle();
        var now = Start;
        for (var i = 0; i < 40; i++)
        {
            var wait = throttle.Begin("anna", "198.51.100.7", now);
            Assert.True(wait <= SignInThrottle.LongestWait);
            now += wait + TimeSpan.FromSeconds(1);
        }
    }

    [Fact]
    public void One_address_trying_many_accounts_is_slowed_down()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < SignInThrottle.FreeForAddress; i++) Wrong(throttle, "account" + i, "198.51.100.7", Start);

        Assert.True(throttle.Begin("another", "198.51.100.7", Start) > TimeSpan.Zero);
        Assert.Equal(TimeSpan.Zero, throttle.Begin("another", "203.0.113.9", Start));
    }

    [Fact]
    public void One_address_cannot_lock_an_account_for_the_person_who_knows_the_password()
    {
        var throttle = new SignInThrottle();
        var now = Start;
        // An hour of one address trying as fast as it is let.
        while (now < Start.AddHours(1))
        {
            var wait = throttle.Begin("admin", "203.0.113.66", now);
            now += wait > TimeSpan.Zero ? wait : TimeSpan.FromSeconds(1);
            Assert.Equal(TimeSpan.Zero, throttle.Begin("admin", "192.0.2.10", now));
            throttle.Succeeded("admin", "192.0.2.10");
        }
    }

    [Fact]
    public void One_account_tried_from_many_addresses_is_slowed_down_for_all()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < SignInThrottle.FreeForAccount; i++) Wrong(throttle, "Anna", "203.0.113." + i, Start);

        Assert.True(throttle.Begin("anna", "192.0.2.50", Start) > TimeSpan.Zero);
        Assert.Equal(TimeSpan.Zero, throttle.Begin("marco", "192.0.2.50", Start));
    }

    [Fact]
    public void A_right_password_and_the_passing_of_time_clear_the_count()
    {
        var throttle = new SignInThrottle();
        Wrong(throttle, "anna", "198.51.100.7", Start, 4);
        Assert.Equal(TimeSpan.Zero, throttle.Begin("anna", "198.51.100.7", Start));
        throttle.Succeeded("anna", "198.51.100.7");
        Wrong(throttle, "anna", "198.51.100.7", Start, 5);
        Assert.True(throttle.Begin("anna", "198.51.100.7", Start) > TimeSpan.Zero);

        var later = Start + SignInThrottle.Window + SignInThrottle.LongestWait;
        Assert.Equal(TimeSpan.Zero, throttle.Begin("anna", "198.51.100.7", later));
    }

    [Fact]
    public void Invented_names_cannot_fill_the_table_to_stop_the_counting()
    {
        var throttle = new SignInThrottle(maxEntries: 300);
        Wrong(throttle, "anna", "198.51.100.7", Start.AddMinutes(1), 5);
        for (var i = 0; i < 400; i++) throttle.Begin("invented" + i, "203.0.113." + (i % 250), Start);

        // Anna's five mistakes are still counted: the invented names, older, went first.
        Assert.True(throttle.Begin("anna", "198.51.100.7", Start.AddMinutes(1)) > TimeSpan.Zero);
    }
}
