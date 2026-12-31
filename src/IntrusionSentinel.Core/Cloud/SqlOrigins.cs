using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>An address or a network a person named as the organisation's own. <c>Text</c> is how it is written back:
/// <c>203.0.113.7</c>, <c>203.0.113.0/24</c>.</summary>
public sealed record SqlOrigin(string Text, IPAddress Network, int Prefix);

/// <summary>
/// The origins of database logins that a person approved (<c>Azure:KnownSqlOrigins</c>). A login from one of them is not
/// reported as a new origin; it stays in the report. An exact address or a network, never a name and never a pattern: a
/// network wider than <see cref="WidestV4"/> or <see cref="WidestV6"/> bits is refused, because it would also hold addresses
/// that anybody can rent in the same cloud. Pure.
/// </summary>
public static class SqlOrigins
{
    /// <summary>The widest network a person may approve: 65,536 IPv4 addresses.</summary>
    public const int WidestV4 = 16;
    public const int WidestV6 = 48;

    /// <summary>The network around an address inside which another address of the same account is not a new origin:
    /// 256 IPv4 addresses, or one IPv6 subnet. Small on purpose: an attacker who rents one address in the same cloud is
    /// not inside it by chance.</summary>
    public const int SameNetworkV4 = 24;
    public const int SameNetworkV6 = 64;

    /// <summary>A network is the account's own only when the account first used it at least this many days before the known
    /// period ends, and on at least <see cref="EstablishedOnDays"/> different days. So the first login of someone who took an
    /// account, which is reported, does not make the addresses beside it silent from the next day on.</summary>
    public const int EstablishedDays = 7;
    public const int EstablishedOnDays = 2;

    /// <summary>Reads what a person wrote: an address or a network, also as a message shows it, with its dots in brackets.</summary>
    public static bool TryParse(string? text, out SqlOrigin origin, out string problem)
    {
        origin = null!;
        problem = "";
        var plain = (text ?? "").Trim().Replace("[.]", ".", StringComparison.Ordinal);
        var slash = plain.IndexOf('/');
        if (Address(slash < 0 ? plain : plain[..slash]) is not { } ip)
        {
            problem = "not an address or a network, such as 203.0.113.7 or 203.0.113.0/24";
            return false;
        }
        var v4 = ip.AddressFamily == AddressFamily.InterNetwork;
        var bits = v4 ? 32 : 128;
        var prefix = bits;
        if (slash >= 0 && (!int.TryParse(plain[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > bits))
        {
            problem = "the number after / is not the size of a network";
            return false;
        }
        var widest = v4 ? WidestV4 : WidestV6;
        if (prefix < widest)
        {
            problem = $"a network wider than /{widest.ToString(CultureInfo.InvariantCulture)} also holds addresses that anybody can rent: name the exact addresses, or smaller networks";
            return false;
        }
        var network = Mask(ip, prefix);
        if (network.GetAddressBytes().All(b => b == 0))
        {
            problem = "not an address a login can come from";
            return false;
        }
        origin = new SqlOrigin(prefix == bits ? network.ToString() : $"{network}/{prefix.ToString(CultureInfo.InvariantCulture)}", network, prefix);
        return true;
    }

    /// <summary>The approved origin this address is in, or null. An address that is not one is in none.</summary>
    public static SqlOrigin? Match(IReadOnlyList<SqlOrigin> origins, string? address)
    {
        if (origins.Count == 0 || Address((address ?? "").Trim()) is not { } ip) return null;
        foreach (var o in origins)
            if (o.Network.AddressFamily == ip.AddressFamily && Mask(ip, o.Prefix).Equals(o.Network)) return o;
        return null;
    }

    // Only what is written as an address, the same way for what a person approves and for what a log says: the system's own
    // reader also takes 2130706433, 0x7f.1, 203.0.113 and an octet with a leading zero, which it reads in base eight.
    private static IPAddress? Address(string text)
    {
        if (text.Length == 0 || !text.All(c => char.IsAsciiHexDigit(c) || c is '.' or ':')) return null;
        var dotted = text.Contains(':', StringComparison.Ordinal) ? text[(text.LastIndexOf(':') + 1)..] : text;
        if (dotted.Contains('.', StringComparison.Ordinal))
        {
            var parts = dotted.Split('.');
            if (parts.Length != 4 || parts.Any(p => p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit) || (p.Length > 1 && p[0] == '0'))) return null;
        }
        else if (!text.Contains(':', StringComparison.Ordinal)) return null;
        if (!IPAddress.TryParse(text, out var ip)) return null;
        return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
    }

    private static IPAddress Mask(IPAddress ip, int prefix)
    {
        var bytes = ip.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] = (byte)(bytes[i] & (0xFF << (8 - keep)));
        }
        return new IPAddress(bytes);
    }
}
