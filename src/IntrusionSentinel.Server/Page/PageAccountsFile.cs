using IntrusionSentinel.Core.Page;

namespace IntrusionSentinel.Server.Page;

/// <summary>
/// The accounts of the password sign-in, as <c>xrc-page</c> wrote them. Read again when the file changes, so an account
/// that a person removes stops entering at once, with no restart. A file that is missing, too large or unreadable holds
/// no account: nobody enters, and the log says why.
/// </summary>
public sealed class PageAccountsFile(string path, ILogger<PageAccountsFile>? logger = null)
{
    private const long MaxBytes = 256 * 1024;
    private const long GraceMilliseconds = 5000;
    private long? _failingSince;
    private readonly Lock _lock = new();
    private (DateTime Written, long Length) _seen = (DateTime.MinValue, -1);
    private IReadOnlyList<PageAccount> _accounts = [];

    public string Path => path;

    public IReadOnlyList<PageAccount> Read()
    {
        lock (_lock)
        {
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists) return Keep((DateTime.MinValue, -1), []);
                var seen = (info.LastWriteTimeUtc, info.Length);
                if (seen == _seen) return _accounts;
                if (info.Length > MaxBytes)
                {
                    logger?.LogWarning("Page: the accounts file {Path} is larger than {Max} bytes: no account is read from it", path, MaxBytes);
                    return Keep(seen, []);
                }
                return Keep(seen, PageAccounts.Parse(File.ReadAllText(path)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // While xrc-page writes the file there is a moment in which it cannot be read: for a few seconds what was
                // read before still holds, so nobody is signed out by a change of another account. After that, nobody enters.
                _failingSince ??= Environment.TickCount64;
                if (Environment.TickCount64 - _failingSince < GraceMilliseconds) return _accounts;
                logger?.LogWarning("Page: the accounts file {Path} cannot be read ({Reason}): nobody can sign in", path, ex.GetType().Name);
                return Keep((DateTime.MinValue, -1), []);
            }
        }
    }

    private IReadOnlyList<PageAccount> Keep((DateTime, long) seen, IReadOnlyList<PageAccount> accounts)
    {
        if (seen.Item2 >= 0) _failingSince = null;
        _seen = seen;
        return _accounts = accounts;
    }
}
