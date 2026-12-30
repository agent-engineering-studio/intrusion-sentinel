using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using IntrusionSentinel.Core.Page;

namespace IntrusionSentinel.Server.Page;

/// <summary>
/// <c>… page …</c>: the accounts of the monitoring page's password sign-in, and the check of the values of the Entra
/// sign-in. Started as root by <c>sudo xrc-page</c>; the service itself exposes nothing that makes or changes an account.
/// A password is read from the input, never from the command line (other users could read it there), and is printed
/// only when this command made it, once. Exit 0 done, 1 refused (with the reason), 2 usage.
/// </summary>
public static class PageCommand
{
    private const string Usage =
        "usage: page list | page add <name> --admin|--viewer [--generate] | page password <name> [--generate] | page remove <name> | " +
        "page adopt --htpasswd <file> | page entra-check --tenant <id> --client <id> --url <https://name[:port]> --machine <azure id> [--identity <client id>]   (all: [--file <accounts file>])";

    public static int Run(string[] args, TextWriter output) => Run(args, Console.In, output, Console.Error, null);

    internal static int Run(string[] args, TextReader input, TextWriter output, TextWriter error, Func<PageEntraOptions, CancellationToken, Task<string?>>? entraCheck)
    {
        var rest = args.ToList();
        var file = Take(rest, "--file") ?? PageOptions.DefaultAccountsFile;
        try
        {
            var generate = rest.Count > 2 && rest[^1] == "--generate";
            if (generate) rest.RemoveAt(rest.Count - 1);
            switch (rest)
            {
                case ["list"] when !generate:
                    return List(file, output);
                case ["add", var name, "--admin" or "--viewer"]:
                    return Set(file, name, rest[2] == "--admin" ? PageAccounts.Admin : PageAccounts.Viewer, generate, add: true, input, output, error);
                case ["password", var name]:
                    return Set(file, name, null, generate, add: false, input, output, error);
                case ["remove", var name] when !generate:
                    return Remove(file, name, output, error);
                case ["adopt", "--htpasswd", var old] when !generate:
                    return Adopt(file, old, output, error);
                case ["entra-check", ..] when !generate:
                    return EntraCheck(rest[1..], output, error, entraCheck ?? CheckEntraAsync);
                default:
                    error.WriteLine(Usage);
                    return 2;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error.WriteLine($"page: {file} cannot be read or written ({ex.GetType().Name}). Run it with sudo.");
            return 1;
        }
    }

    private static int List(string file, TextWriter output)
    {
        var accounts = Load(file);
        if (accounts.Count == 0)
        {
            output.WriteLine("no account: nobody can sign in with a password. Add one: sudo xrc-page add <name> --admin");
            return 0;
        }
        foreach (var a in accounts)
            output.WriteLine($"{a.Name}\t{(a.Admin ? "administrator" : "viewer")}{(PageAccounts.IsOld(a.Hash) ? "\tpassword kept in the old form: set it again with sudo xrc-page password " + a.Name : "")}");
        return 0;
    }

    private static int Set(string file, string name, string? kind, bool generate, bool add, TextReader input, TextWriter output, TextWriter error)
    {
        if (!PageAccounts.IsName(name))
        {
            error.WriteLine("page: a name holds only letters, digits and . _ @ - (64 at most).");
            return 1;
        }
        var accounts = Load(file).ToList();
        var existing = PageAccounts.Find(accounts, name);
        if (add && existing is not null)
        {
            error.WriteLine($"page: the account {existing.Name} exists already. To change its password: sudo xrc-page password {existing.Name}");
            return 1;
        }
        if (!add && existing is null)
        {
            error.WriteLine($"page: there is no account {name}. See them: sudo xrc-page list");
            return 1;
        }
        var password = generate ? Generate() : input.ReadLine();
        if (PageAccounts.PasswordProblem(password) is { } problem)
        {
            error.WriteLine($"page: {problem}. Nothing changed.");
            return 1;
        }
        var account = new PageAccount(existing?.Name ?? name, kind ?? existing!.Kind, PageAccounts.Hash(password!));
        if (existing is null) accounts.Add(account);
        else accounts[accounts.IndexOf(existing)] = account;
        Save(file, accounts);
        output.WriteLine(add
            ? $"added {account.Name} as {(account.Admin ? "an administrator" : "a viewer")}"
            : $"the password of {account.Name} is changed: who was signed in with the old one must sign in again");
        // Shown only now, and only because this command made it.
        if (generate) output.WriteLine($"password: {password}");
        return 0;
    }

    private static int Remove(string file, string name, TextWriter output, TextWriter error)
    {
        var accounts = Load(file).ToList();
        if (PageAccounts.Find(accounts, name) is not { } account)
        {
            error.WriteLine($"page: there is no account {name}.");
            return 1;
        }
        if (account.Admin && accounts.Count(a => a.Admin) == 1)
        {
            error.WriteLine($"page: {account.Name} is the only administrator: add another one first, or nobody could see the administrator's part.");
            return 1;
        }
        accounts.Remove(account);
        Save(file, accounts);
        output.WriteLine($"removed {account.Name}: it no longer signs in, and its session is ended");
        return 0;
    }

    /// <summary>
    /// The upgrade from a version where nginx asked for one user and one password: that account becomes an administrator
    /// with the same password. Only when there is no account yet: it never replaces what a person set since.
    /// </summary>
    private static int Adopt(string file, string htpasswd, TextWriter output, TextWriter error)
    {
        if (Load(file).Count > 0)
        {
            output.WriteLine("kept: the page has accounts already");
            return 0;
        }
        if (!File.Exists(htpasswd))
        {
            error.WriteLine($"page: {htpasswd} is not there: no account to keep.");
            return 1;
        }
        var adopted = new List<PageAccount>();
        foreach (var line in File.ReadLines(htpasswd).Take(100))
        {
            var parts = line.Trim().Split(':', 2);
            if (parts.Length == 2 && PageAccounts.IsName(parts[0]) && PageAccounts.IsOld(parts[1]) && PageAccounts.Find(adopted, parts[0]) is null &&
                PageAccounts.Parse($"{parts[0]}:{PageAccounts.Admin}:{parts[1]}") is [var account])
                adopted.Add(account);
        }
        if (adopted.Count == 0)
        {
            error.WriteLine($"page: no account in {htpasswd} is in a form that can be kept.");
            return 1;
        }
        Save(file, adopted);
        output.WriteLine($"adopted {string.Join(", ", adopted.Select(a => a.Name))} as administrator, with the same password");
        return 0;
    }

    private static int EntraCheck(List<string> rest, TextWriter output, TextWriter error, Func<PageEntraOptions, CancellationToken, Task<string?>> check)
    {
        var entra = new PageEntraOptions
        {
            TenantId = Take(rest, "--tenant") ?? "",
            ClientId = Take(rest, "--client") ?? "",
            PublicUrl = Take(rest, "--url") ?? "",
            MachineId = Take(rest, "--machine") ?? "",
            IdentityClientId = Take(rest, "--identity") ?? "",
        };
        if (rest.Count > 0)
        {
            error.WriteLine(Usage);
            return 2;
        }
        if (entra.Problem() is { } problem)
        {
            error.WriteLine("page: " + problem.Replace("Page:Entra:TenantId", "the directory (tenant) id").Replace("Page:Entra:ClientId", "the application (client) id")
                .Replace("Page:Entra:PublicUrl", "the page's address").Replace("Page:Entra:MachineId", "the machine's id").Replace("Page:Entra:IdentityClientId", "the identity's client id"));
            return 1;
        }
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        if (check(entra, cancel.Token).GetAwaiter().GetResult() is { } refused)
        {
            error.WriteLine("page: " + refused);
            return 1;
        }
        output.WriteLine("the values are right: Microsoft's sign-in knows the organisation, and the machine's identity can read who is an administrator");
        return 0;
    }

    /// <summary>Two readings, nothing written: that Microsoft's sign-in knows the organisation, and that the machine's
    /// identity may read the roles on the machine. The reason when one fails, in words for a person; null when both pass.</summary>
    internal static async Task<string?> CheckEntraAsync(PageEntraOptions entra, CancellationToken ct)
    {
        using var http = MachineRoles.CreateHttp();
        try
        {
            using var metadata = await http.GetAsync(entra.Authority + "/.well-known/openid-configuration", ct);
            if (metadata.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.NotFound)
                return "Microsoft's sign-in does not know this directory (tenant) id. Nothing changed.";
            if (!metadata.IsSuccessStatusCode) return $"Microsoft's sign-in answered {(int)metadata.StatusCode} about the organisation. Nothing changed.";
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return "Microsoft's sign-in (login.microsoftonline.com) cannot be reached from this machine. Nothing changed.";
        }

        string bearer;
        try { bearer = await MachineRoles.IdentityToken(entra)(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return "the machine gave no token for its identity: is this a virtual machine in Azure with a managed identity" +
                   (entra.IdentityClientId.Length > 0 ? ", and is --identity the client id of one of its identities" : "") + "? Nothing changed.";
        }
        try
        {
            // An account that does not exist: the answer is an empty list when the identity may read, a refusal when not.
            using var request = new HttpRequestMessage(HttpMethod.Get, MachineRole.Request(entra.MachineId, Guid.NewGuid().ToString()));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            using var roles = await http.SendAsync(request, ct);
            if (roles.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
                return "the machine's identity may not read the role assignments on the machine. An administrator of Azure gives it the role Reader on the machine. Nothing changed.";
            if (roles.StatusCode == HttpStatusCode.NotFound) return "Azure does not know this machine's id. Nothing changed.";
            if (!roles.IsSuccessStatusCode) return $"Azure answered {(int)roles.StatusCode} about the roles on the machine. Nothing changed.";
            MachineRole.Read(await roles.Content.ReadAsStringAsync(ct), entra.MachineId);
            return null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or FormatException)
        {
            return "Azure Resource Manager (management.azure.com) did not give an answer that can be read. Nothing changed.";
        }
    }

    private static IReadOnlyList<PageAccount> Load(string file) => File.Exists(file) ? PageAccounts.Parse(File.ReadAllText(file)) : [];

    // Written whole to a file next to it and moved over: the service never reads half a file. Root and the service's group
    // only; xrc-page gives it the group.
    private static void Save(string file, IEnumerable<PageAccount> accounts)
    {
        var temp = file + ".new";
        File.WriteAllText(temp, PageAccounts.Write(accounts));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        File.Move(temp, file, overwrite: true);
    }

    // 20 characters from an alphabet with no look-alikes: about 115 bits.
    private static string Generate()
    {
        const string alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        return RandomNumberGenerator.GetString(alphabet, 20);
    }

    private static string? Take(List<string> args, string name)
    {
        var at = args.IndexOf(name);
        if (at < 0 || at + 1 >= args.Count) return null;
        var value = args[at + 1];
        args.RemoveRange(at, 2);
        return value;
    }
}
