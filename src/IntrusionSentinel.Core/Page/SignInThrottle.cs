namespace IntrusionSentinel.Core.Page;

/// <summary>
/// Slows down repeated wrong passwords at the page's sign-in, by account and by address. The first few mistakes cost
/// nothing; after them each new one makes the next try wait, twice as long each time, up to a limit. It only counts: who
/// is refused and why is the caller's to log. Kept in memory: a restart forgets it.
/// </summary>
public sealed class SignInThrottle(int free = 5, int maxEntries = 5000)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan FirstWait = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan LongestWait = TimeSpan.FromMinutes(15);

    private readonly Dictionary<string, (int Failures, DateTimeOffset Last)> _entries = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();

    /// <summary>How long this account, from this address, has to wait before a password is even looked at. Zero: now.</summary>
    public TimeSpan Wait(string account, string address, DateTimeOffset now)
    {
        lock (_lock)
        {
            var a = WaitOf(AccountKey(account), now);
            var b = WaitOf(AddressKey(address), now);
            return a > b ? a : b;
        }
    }

    public void Failed(string account, string address, DateTimeOffset now)
    {
        lock (_lock)
        {
            if (_entries.Count >= maxEntries) Forget(now);
            Count(AccountKey(account), now);
            Count(AddressKey(address), now);
        }
    }

    /// <summary>A right password clears the account's count and the address's.</summary>
    public void Succeeded(string account, string address)
    {
        lock (_lock)
        {
            _entries.Remove(AccountKey(account));
            _entries.Remove(AddressKey(address));
        }
    }

    private TimeSpan WaitOf(string key, DateTimeOffset now)
    {
        if (!_entries.TryGetValue(key, out var e) || now - e.Last > Window || e.Failures < free) return TimeSpan.Zero;
        var doubled = Math.Min(e.Failures - free, 10);
        var wait = TimeSpan.FromTicks(Math.Min(FirstWait.Ticks << doubled, LongestWait.Ticks));
        var left = e.Last + wait - now;
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    private void Count(string key, DateTimeOffset now)
    {
        var failures = _entries.TryGetValue(key, out var e) && now - e.Last <= Window ? e.Failures + 1 : 1;
        _entries[key] = (failures, now);
    }

    // Full: what is too old to count goes; if all of it still counts, the oldest half goes, so the table cannot be filled
    // with invented names to make the counting stop.
    private void Forget(DateTimeOffset now)
    {
        foreach (var key in _entries.Where(e => now - e.Value.Last > Window).Select(e => e.Key).ToList()) _entries.Remove(key);
        if (_entries.Count < maxEntries) return;
        foreach (var key in _entries.OrderBy(e => e.Value.Last).Take(maxEntries / 2).Select(e => e.Key).ToList()) _entries.Remove(key);
    }

    private static string AccountKey(string account) => "a:" + account.ToLowerInvariant();
    private static string AddressKey(string address) => "i:" + address;
}
