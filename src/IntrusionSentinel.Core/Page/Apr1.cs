using System.Security.Cryptography;
using System.Text;

namespace IntrusionSentinel.Core.Page;

/// <summary>
/// The <c>$apr1$</c> hash of nginx's and Apache's password files (MD5 run a thousand times, with a salt). Only checked,
/// never made: an install from before the page's own sign-in kept its one account in that form, and the account has to
/// enter with the same password after the upgrade. Every password set since is hashed by <see cref="PageAccounts"/>.
/// </summary>
public static class Apr1
{
    public const string Prefix = "$apr1$";
    private const string Alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    /// <summary>Whether <paramref name="password"/> gives <paramref name="hash"/>. False for anything that is not an apr1 hash.</summary>
    public static bool Verify(string password, string hash)
    {
        if (!hash.StartsWith(Prefix, StringComparison.Ordinal)) return false;
        var rest = hash[Prefix.Length..];
        var end = rest.IndexOf('$');
        if (end is < 1 or > 8) return false;
        var made = Make(Encoding.UTF8.GetBytes(password), rest[..end]);
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(made), Encoding.ASCII.GetBytes(hash));
    }

    private static string Make(byte[] password, string saltText)
    {
        var salt = Encoding.ASCII.GetBytes(saltText);
        var magic = Encoding.ASCII.GetBytes(Prefix);
#pragma warning disable CA5351 // MD5 is what this old format is made of: it is only read here, to let an old account in.
        var final = MD5.HashData([.. password, .. salt, .. password]);
        var first = new List<byte>([.. password, .. magic, .. salt]);
        for (var left = password.Length; left > 0; left -= 16) first.AddRange(final.AsSpan(0, Math.Min(16, left)));
        for (var i = password.Length; i != 0; i >>= 1) first.Add((i & 1) != 0 ? (byte)0 : password[0]);
        final = MD5.HashData([.. first]);

        for (var i = 0; i < 1000; i++)
        {
            var round = new List<byte>();
            round.AddRange((i & 1) != 0 ? password : final);
            if (i % 3 != 0) round.AddRange(salt);
            if (i % 7 != 0) round.AddRange(password);
            round.AddRange((i & 1) != 0 ? final : password);
            final = MD5.HashData([.. round]);
        }
#pragma warning restore CA5351

        var text = new StringBuilder(Prefix).Append(saltText).Append('$');
        To64(text, (final[0] << 16) | (final[6] << 8) | final[12], 4);
        To64(text, (final[1] << 16) | (final[7] << 8) | final[13], 4);
        To64(text, (final[2] << 16) | (final[8] << 8) | final[14], 4);
        To64(text, (final[3] << 16) | (final[9] << 8) | final[15], 4);
        To64(text, (final[4] << 16) | (final[10] << 8) | final[5], 4);
        To64(text, final[11], 2);
        return text.ToString();
    }

    private static void To64(StringBuilder text, int value, int count)
    {
        for (; count > 0; count--, value >>= 6) text.Append(Alphabet[value & 0x3f]);
    }
}
