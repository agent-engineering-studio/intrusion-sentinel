namespace IntrusionSentinel.Core.Page;

/// <summary>
/// Slows down repeated wrong passwords at the page's sign-in. Three counts, each over the last <see cref="Window"/>:
/// one account tried from one address (the first <see cref="Free"/> tries cost nothing), one address whatever the account
/// (<see cref="FreeForAddress"/>), and one account from every address together (<see cref="FreeForAccount"/>, much
/// higher). Past its free tries a count makes the next try wait, twice as long each time, up to
/// <see cref="LongestWait"/>.
/// <para>
/// A try is counted when it starts (<see cref="Begin"/>), in the same step that checks the wait: guesses sent all at
/// once are counted one by one, and only the free ones are looked at. A right password takes its own try back.
/// </para>
/// <para>
/// One address cannot lock an account for the others: its own pair is stopped long before the account's count is
/// reached, so the person with the right password still enters from elsewhere.
/// </para>
/// It only counts: who is refused and why is the caller's to log. Kept in memory: a restart forgets it.
/// </summary>
public sealed class SignInThrottle(int maxEntries = 5000)
{
    public const int Free = 5;
    public const int FreeForAddress = 10;
    public const int FreeForAccount = 30;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan FirstWait = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan LongestWait = TimeSpan.FromMinutes(15);

    private readonly Dictionary<string, (int Tries, DateTimeOffset First, DateTimeOffset Last)> _entries = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();

    /// <summary>
    /// A try starts. Zero: it is counted and the password may be looked at. More than zero: it is not counted and not
    /// looked at, and this is how long to wait.
    /// </summary>
    public TimeSpan Begin(string account, string address, DateTimeOffset now)
    {
        var keys = Keys(account, address);
        lock (_lock)
        {
            var wait = TimeSpan.Zero;
            foreach (var (key, free) in keys)
            {
                var one = WaitOf(key, free, now);
                if (one > wait) wait = one;
            }
            if (wait > TimeSpan.Zero) return wait;
            if (_entries.Count + keys.Length > maxEntries) Forget(now);
            foreach (var (key, _) in keys)
                _entries[key] = _entries.TryGetValue(key, out var e) && Counts(key, e, now) ? (e.Tries + 1, e.First, now) : (1, now, now);
            return TimeSpan.Zero;
        }
    }

    /// <summary>The password was right: this account from this address starts again from nothing, and the try is taken
    /// back from the other two counts.</summary>
    public void Succeeded(string account, string address)
    {
        var keys = Keys(account, address);
        lock (_lock)
        {
            _entries.Remove(keys[0].Key);
            foreach (var (key, _) in keys[1..])
            {
                if (!_entries.TryGetValue(key, out var e)) continue;
                if (e.Tries <= 1) _entries.Remove(key);
                else _entries[key] = (e.Tries - 1, e.First, e.Last);
            }
        }
    }

    private TimeSpan WaitOf(string key, int free, DateTimeOffset now)
    {
        if (!_entries.TryGetValue(key, out var e) || !Counts(key, e, now) || e.Tries < free) return TimeSpan.Zero;
        var doubled = Math.Min(e.Tries - free, 10);
        var wait = TimeSpan.FromTicks(Math.Min(FirstWait.Ticks << doubled, LongestWait.Ticks));
        var left = e.Last + wait - now;
        return left > TimeSpan.Zero ? left : TimeSpan.Zero;
    }

    // One account from one address: the count lasts as long as the tries go on, so the wait keeps growing for who insists.
    // An address, and an account from everywhere: the count is of one window and then starts again, so tries spread over
    // hours never add up to a lock for everyone.
    private static bool Counts(string key, (int Tries, DateTimeOffset First, DateTimeOffset Last) e, DateTimeOffset now) =>
        key[0] == 'p' ? now - e.Last <= Window : now - e.First <= Window;

    // Full: what is too old to count goes; if all of it still counts, the oldest half goes, so the table cannot be filled
    // with invented names to make the counting stop.
    private void Forget(DateTimeOffset now)
    {
        foreach (var key in _entries.Where(e => now - e.Value.Last > Window).Select(e => e.Key).ToList()) _entries.Remove(key);
        if (_entries.Count < maxEntries) return;
        foreach (var key in _entries.OrderBy(e => e.Value.Last).Take(maxEntries / 2).Select(e => e.Key).ToList()) _entries.Remove(key);
    }

    private static (string Key, int Free)[] Keys(string account, string address)
    {
        var name = account.ToLowerInvariant();
        return [("p:" + name + "|" + address, Free), ("i:" + address, FreeForAddress), ("a:" + name, FreeForAccount)];
    }
}
