using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace IntrusionSentinel.Core.Page;

/// <summary>One account of the page's password sign-in: a name, what it may see, and the hash of its password.</summary>
public sealed record PageAccount(string Name, string Kind, string Hash)
{
    public bool Admin => Kind == PageAccounts.Admin;
}

/// <summary>
/// The accounts of the monitoring page when people sign in with a user name and a password: the file a person on the
/// server writes with <c>xrc-page</c> (one account a line, <c>name:kind:hash</c>), and the hashing of the passwords. A
/// password is never kept: only its hash, PBKDF2 for every password set now, and nginx's old <c>$apr1$</c> for the account
/// an install had before the page had a sign-in of its own.
/// </summary>
public static partial class PageAccounts
{
    public const string Admin = "admin";
    public const string Viewer = "viewer";
    public const int MinPassword = 10;
    public const int MaxPassword = 256;

    private const string Pbkdf2 = "pbkdf2-sha256";
    private const int Rounds = 210_000;
    private const int MaxRounds = 5_000_000;

    [GeneratedRegex(@"^[A-Za-z0-9._@-]{1,64}$")]
    private static partial Regex NameRegex();

    /// <summary>A name the file can hold and the log can show as it is: letters, digits and <c>. _ @ -</c>.</summary>
    public static bool IsName(string? name) => name is not null && NameRegex().IsMatch(name);

    public static bool IsKind(string? kind) => kind is Admin or Viewer;

    /// <summary>The accounts of a file's text. A line that is not understood is left out: it lets nobody in. A name written
    /// twice counts once, the first time; names differ by more than their capitals.</summary>
    public static IReadOnlyList<PageAccount> Parse(string? text)
    {
        var accounts = new List<PageAccount>();
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var parts = line.Split(':', 3);
            if (parts.Length != 3 || !IsName(parts[0]) || !IsKind(parts[1]) || !IsHash(parts[2])) continue;
            if (accounts.Any(a => Same(a.Name, parts[0]))) continue;
            accounts.Add(new PageAccount(parts[0], parts[1], parts[2]));
        }
        return accounts;
    }

    public static string Write(IEnumerable<PageAccount> accounts) =>
        "# The accounts of the monitoring page (name:kind:hash). Written by xrc-page: do not edit by hand.\n" +
        string.Concat(accounts.Select(a => $"{a.Name}:{a.Kind}:{a.Hash}\n"));

    public static PageAccount? Find(IEnumerable<PageAccount> accounts, string? name) =>
        name is null ? null : accounts.FirstOrDefault(a => Same(a.Name, name));

    public static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>Why a password cannot be used, or null when it can.</summary>
    public static string? PasswordProblem(string? password) => password switch
    {
        null or "" => "the password is empty",
        { Length: < MinPassword } => $"the password is shorter than {MinPassword} characters",
        { Length: > MaxPassword } => $"the password is longer than {MaxPassword} characters",
        _ when password.Any(char.IsControl) => "the password holds a character that cannot be typed",
        _ => null,
    };

    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, Rounds, HashAlgorithmName.SHA256, 32);
        return $"{Pbkdf2}${Rounds}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    /// <summary>Whether the password gives the hash. A hash that is not understood matches nothing.</summary>
    public static bool Verify(string password, string hash)
    {
        if (password.Length > MaxPassword) return false;
        // The old form is quick to check: the slow check is done too and thrown away, so that the account an upgrade kept
        // does not answer faster than a name that does not exist.
        if (hash.StartsWith(Apr1.Prefix, StringComparison.Ordinal)) return Verify(password, Nobody) | Apr1.Verify(password, hash);
        var parts = hash.Split('$');
        if (parts.Length != 4 || parts[0] != Pbkdf2 || !int.TryParse(parts[1], out var rounds) || rounds is < 1 or > MaxRounds) return false;
        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var expected = Convert.FromBase64String(parts[3]);
            if (expected.Length is < 16 or > 64) return false;
            var made = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, rounds, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(made, expected);
        }
        catch (FormatException) { return false; }
    }

    /// <summary>A hash made here, checked in vain for a name that does not exist: a wrong name then takes as long as a wrong password.</summary>
    public static readonly string Nobody = Hash(Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));

    /// <summary>Whether a hash is the old kind, which a person should replace by setting the password again.</summary>
    public static bool IsOld(string hash) => hash.StartsWith(Apr1.Prefix, StringComparison.Ordinal);

    private static bool IsHash(string hash) =>
        hash.Length is > 20 and < 200 && !hash.Any(char.IsWhiteSpace) && !hash.Contains(':') &&
        (hash.StartsWith(Apr1.Prefix, StringComparison.Ordinal) || hash.StartsWith(Pbkdf2 + "$", StringComparison.Ordinal));
}
