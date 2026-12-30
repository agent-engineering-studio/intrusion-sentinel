using IntrusionSentinel.Core.Page;

namespace IntrusionSentinel.Server.Page;

/// <summary>
/// How people sign in to the monitoring page (section <c>Page</c>; written by <c>xrc-page</c> in
/// <c>/etc/intrusion-sentinel/page.env</c>). With a user name and a password kept on the server, or with Microsoft Entra
/// ID when the server is a machine in Azure. One way for each server, never both. There is no setting that opens the
/// page without a sign-in.
/// </summary>
public sealed class PageOptions
{
    public const string SectionName = "Page";
    public const string Password = "password";
    public const string EntraId = "entra";
    public const string DefaultAccountsFile = "/etc/intrusion-sentinel/page-users";
    public const int MaxSessionHours = 8;

    /// <summary><c>password</c> (the default) or <c>entra</c>.</summary>
    public string SignIn { get; set; } = Password;

    /// <summary>The accounts of the password sign-in, written by <c>xrc-page</c>.</summary>
    public string AccountsFile { get; set; } = DefaultAccountsFile;

    /// <summary>How long a session lasts, in hours: 1 to 8. It is not renewed: after it, the person signs in again.</summary>
    public int SessionHours { get; set; } = MaxSessionHours;

    /// <summary>The id of the key that the package's nginx adds to what the page asks. A request with it comes from a
    /// browser, so a person must have signed in; a request with any other key is an agent's and is not touched.</summary>
    public string KeyId { get; set; } = "dashboard";

    /// <summary>Only for a lab opened at a local address over plain HTTP: the session's cookie is then not marked as
    /// "HTTPS only", which some browsers refuse even on the same computer. Never on a real server, and refused with the
    /// Entra sign-in. The package's own site is always HTTPS and never sets it.</summary>
    public bool PlainHttp { get; set; }

    public PageEntraOptions Entra { get; set; } = new();

    public bool IsEntra => string.Equals(SignIn, EntraId, StringComparison.OrdinalIgnoreCase);

    public string Method => IsEntra ? EntraId : Password;

    public TimeSpan Session => TimeSpan.FromHours(Math.Clamp(SessionHours, 1, MaxSessionHours));

    public void Validate()
    {
        if (!IsEntra && !string.Equals(SignIn, Password, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Page:SignIn '{SignIn}' is not valid: expected {Password} or {EntraId}.");
        if (SessionHours is < 1 or > MaxSessionHours)
            throw new InvalidOperationException($"Page:SessionHours is {SessionHours}: expected 1 to {MaxSessionHours}.");
        if (string.IsNullOrWhiteSpace(KeyId)) throw new InvalidOperationException("Page:KeyId is empty.");
        if (IsEntra && PlainHttp) throw new InvalidOperationException("Page:PlainHttp cannot be on with the Entra sign-in: the page must be on HTTPS.");
        if (IsEntra && Entra.Problem() is { } problem)
            throw new InvalidOperationException($"{problem} Set the Entra sign-in again with sudo xrc-page entra, or go back with sudo xrc-page password.");
    }
}

/// <summary>The application registered in Microsoft Entra ID, and the machine whose administrators are the page's. No
/// secret: the sign-in's answer is a token signed by Microsoft, and the roles are read with the machine's own identity.</summary>
public sealed class PageEntraOptions
{
    public const string CallbackPath = "/auth/entra/callback";

    /// <summary>The organisation's directory (tenant) id. Only its accounts are accepted.</summary>
    public string TenantId { get; set; } = "";

    /// <summary>The application (client) id of the registration.</summary>
    public string ClientId { get; set; } = "";

    /// <summary>The address people open the page at, as <c>https://name[:port]</c>. The registration lists it.</summary>
    public string PublicUrl { get; set; } = "";

    /// <summary>The Azure id of the virtual machine the server runs on.</summary>
    public string MachineId { get; set; } = "";

    /// <summary>The client id of a user-assigned identity of the machine; empty for the system-assigned one.</summary>
    public string IdentityClientId { get; set; } = "";

    /// <summary>For how long an answer about a person's role is kept, in minutes: 1 to 60.</summary>
    public int RoleCheckMinutes { get; set; } = 30;

    public TimeSpan RoleCheck => TimeSpan.FromMinutes(Math.Clamp(RoleCheckMinutes, 1, 60));

    public string Authority => $"https://login.microsoftonline.com/{TenantId.ToLowerInvariant()}/v2.0";

    public string Origin => PublicUrl.TrimEnd('/');

    public string RedirectUri => Origin + CallbackPath;

    /// <summary>What is wrong with the values, in words for a person, or null.</summary>
    public string? Problem()
    {
        if (!MachineRole.IsGuid(TenantId)) return "Page:Entra:TenantId is not a directory (tenant) id.";
        if (!MachineRole.IsGuid(ClientId)) return "Page:Entra:ClientId is not an application (client) id.";
        if (!IsPublicUrl(PublicUrl)) return "Page:Entra:PublicUrl is not an address like https://name or https://name:port.";
        if (!MachineRole.IsMachineId(MachineId)) return "Page:Entra:MachineId is not the Azure id of a virtual machine.";
        if (IdentityClientId.Length > 0 && !MachineRole.IsGuid(IdentityClientId)) return "Page:Entra:IdentityClientId is not the client id of an identity.";
        if (RoleCheckMinutes is < 1 or > 60) return $"Page:Entra:RoleCheckMinutes is {RoleCheckMinutes}: expected 1 to 60.";
        return null;
    }

    public static bool IsPublicUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && uri.Host.Length > 0 &&
        uri.AbsolutePath == "/" && uri.Query.Length == 0 && uri.Fragment.Length == 0 && uri.UserInfo.Length == 0 &&
        !url!.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '\\' or '"' or '\'' or '$' or '`');
}
