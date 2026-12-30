using System.Text.Json;
using System.Text.RegularExpressions;

namespace IntrusionSentinel.Core.Page;

/// <summary>What Azure answered about one person's roles on the machine: administrator or not, and where the rest of the
/// answer is when it came in pages.</summary>
public sealed record MachineRoleAnswer(bool Administrator, Uri? Next);

/// <summary>
/// Who is an administrator of the page when people sign in with Microsoft Entra ID: who holds, on the virtual machine the
/// server runs on, the Azure role that lets a person sign in to it as administrator (the built-in
/// <i>Virtual Machine Administrator Login</i>). The same role, given in the same place: the page keeps no list. Here is
/// only the question to Azure Resource Manager and the reading of its answer; asking is the server's.
/// </summary>
public static partial class MachineRole
{
    /// <summary>The built-in role <i>Virtual Machine Administrator Login</i>. <i>Virtual Machine User Login</i> is another
    /// role and is not enough; neither are Owner and Contributor, which do not let a person sign in to the machine.</summary>
    public const string AdministratorLogin = "1c0163c0-47e6-4577-8991-ea5c82e286e4";

    public const string Host = "management.azure.com";
    public const string Scope = "https://management.azure.com/.default";

    [GeneratedRegex(@"^/subscriptions/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/Microsoft\.Compute/virtualMachines/[A-Za-z0-9._-]{1,64}$", RegexOptions.IgnoreCase)]
    private static partial Regex MachineRegex();

    [GeneratedRegex(@"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", RegexOptions.IgnoreCase)]
    private static partial Regex GuidRegex();

    /// <summary>The Azure id of a virtual machine, as the machine's own metadata gives it.</summary>
    public static bool IsMachineId(string? id) => id is not null && MachineRegex().IsMatch(id);

    public static bool IsGuid(string? id) => id is not null && GuidRegex().IsMatch(id);

    /// <summary>The role assignments of one person that hold on the machine: theirs and those of the groups they are in.</summary>
    public static Uri Request(string machineId, string objectId)
    {
        if (!IsMachineId(machineId)) throw new ArgumentException("not the Azure id of a virtual machine", nameof(machineId));
        if (!IsGuid(objectId)) throw new ArgumentException("not the id of an account", nameof(objectId));
        return new Uri($"https://{Host}{machineId}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=assignedTo('{objectId.ToLowerInvariant()}')");
    }

    /// <summary>
    /// Reads Azure's answer. Administrator only when an assignment names the role and was given on the machine or on what
    /// holds it (its resource group, its subscription, a management group). An answer that is not the expected shape is an
    /// error, never a yes.
    /// </summary>
    public static MachineRoleAnswer Read(string json, string machineId)
    {
        JsonDocument document;
        try { document = JsonDocument.Parse(json); }
        catch (JsonException) { throw new FormatException("Azure's answer about the roles is not JSON"); }
        using (document)
        {
            if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty("value", out var value) ||
                value.ValueKind != JsonValueKind.Array)
                throw new FormatException("Azure's answer about the roles has no list");

            var administrator = false;
            foreach (var item in value.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("properties", out var p) || p.ValueKind != JsonValueKind.Object) continue;
                var role = Text(p, "roleDefinitionId");
                var scope = Text(p, "scope");
                if (role is null || scope is null) continue;
                if (role.EndsWith("/roleDefinitions/" + AdministratorLogin, StringComparison.OrdinalIgnoreCase) && Holds(scope, machineId))
                    administrator = true;
            }

            Uri? next = null;
            if (Text(document.RootElement, "nextLink") is { } link && Uri.TryCreate(link, UriKind.Absolute, out var uri) &&
                uri.Scheme == Uri.UriSchemeHttps && string.Equals(uri.Host, Host, StringComparison.OrdinalIgnoreCase))
                next = uri;
            return new MachineRoleAnswer(administrator, next);
        }
    }

    // On the machine itself or above it. Never below it (an extension of the machine is not the machine).
    private static bool Holds(string scope, string machineId)
    {
        scope = scope.TrimEnd('/');
        if (scope.Length == 0) return true;
        if (scope.StartsWith("/providers/Microsoft.Management/managementGroups/", StringComparison.OrdinalIgnoreCase)) return true;
        return string.Equals(scope, machineId, StringComparison.OrdinalIgnoreCase) ||
               machineId.StartsWith(scope + "/", StringComparison.OrdinalIgnoreCase);
    }

    private static string? Text(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
}
