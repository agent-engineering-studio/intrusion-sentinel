using System.Globalization;
using System.Text.Json;
using Xunit;

namespace IntrusionSentinel.Core.Tests.Cloud;

/// <summary>
/// The tables the Azure queries read, as Microsoft documents them and not as our queries need them: that is the point of checking.
/// From learn.microsoft.com/azure/azure-monitor/reference/tables (appdependencies, apprequests, securityalert, agwfirewalllogs,
/// azurediagnostics) and, for the SQL audit's columns, learn.microsoft.com/azure/azure-sql/database/audit-log-format. Read on
/// 2026-12-28; columns about the client's device and billing are left out. A real workspace can still differ (specs/003, T016).
/// </summary>
internal static class KqlTables
{
    private const string App = "TimeGenerated: datetime, Id: string, Name: string, Success: bool, ResultCode: string, DurationMs: real, ItemCount: int, "
        + "OperationId: string, OperationName: string, ParentId: string, Properties: dynamic, Measurements: dynamic, AppRoleName: string, AppRoleInstance: string, "
        + "ClientIP: string, ClientCity: string, ClientCountryOrRegion: string, ClientStateOrProvince: string, SDKVersion: string, Type: string, _ResourceId: string";

    // The classic names of the same data, which the Application Insights portal uses: the guide's examples are written for it.
    private const string Classic = "timestamp: datetime, id: string, name: string, success: string, resultCode: string, duration: real, itemCount: int, "
        + "operation_Id: string, operation_Name: string, customDimensions: dynamic, client_IP: string, client_City: string, client_CountryOrRegion: string, cloud_RoleName: string";

    public static readonly IReadOnlyDictionary<string, string> Workspace = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["AppDependencies"] = App + ", Data: string, DependencyType: string, Target: string",
        ["AppRequests"] = App + ", Url: string, Source: string",
        ["SecurityAlert"] = "TimeGenerated: datetime, AlertLink: string, AlertName: string, AlertSeverity: string, AlertType: string, CompromisedEntity: string, "
            + "Description: string, DisplayName: string, StartTime: datetime, EndTime: datetime, Entities: string, ExtendedProperties: string, IsIncident: bool, "
            + "ProcessingEndTime: datetime, ProductName: string, ProviderName: string, RemediationSteps: string, ResourceId: string, Status: string, "
            + "SystemAlertId: string, Tactics: string, VendorName: string, VendorOriginalId: string",
        ["AGWFirewallLogs"] = "TimeGenerated: datetime, Action: string, ClientIp: string, ClientPort: int, DetailedData: string, DetailedMessage: string, "
            + "Hostname: string, InstanceId: string, Message: string, OperationName: string, PolicyId: string, PolicyScope: string, RequestUri: string, "
            + "RuleId: string, RuleSetType: string, RuleSetVersion: string, Site: string, TransactionId: string, _ResourceId: string",
        ["AzureDiagnostics"] = "TimeGenerated: datetime, Category: string, Resource: string, ResourceGroup: string, ResourceProvider: string, ResourceType: string, "
            + "OperationName: string, action_id_s: string, action_name_s: string, application_name_s: string, client_ip_s: string, database_name_s: string, "
            + "database_principal_name_s: string, event_time_t: datetime, LogicalServerName_s: string, server_instance_name_s: string, "
            + "server_principal_name_s: string, statement_s: string, succeeded_s: string, _ResourceId: string",
    };

    public static readonly IReadOnlyDictionary<string, string> ApplicationInsights = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["dependencies"] = Classic + ", target: string, type: string, data: string",
        ["requests"] = Classic + ", url: string, source: string",
    };

    /// <summary>The rows as KQL: a <c>datatable</c> with every column of the table, empty where the row says nothing.</summary>
    public static string Rows(string table, IEnumerable<IReadOnlyDictionary<string, object>> rows)
    {
        var columns = Workspace[table].Split(", ").Select(c => c.Split(": ")).Select(c => (Name: c[0], Type: c[1])).ToList();
        var cells = rows.SelectMany(row =>
        {
            Assert.Empty(row.Keys.Except(columns.Select(c => c.Name)));
            return columns.Select(c => row.TryGetValue(c.Name, out var v) ? Cell(v) : c.Type == "string" ? "\"\"" : $"{c.Type}(null)");
        });
        return $"datatable({Workspace[table]})[{string.Join(", ", cells)}]";
    }

    private static string Cell(object value) => value switch
    {
        DateTimeOffset at => $"datetime({at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture)})",
        bool b => b ? "true" : "false",
        int n => n.ToString(CultureInfo.InvariantCulture),
        double d => $"real({d.ToString(CultureInfo.InvariantCulture)})",
        _ => JsonSerializer.Serialize((string)value),
    };
}
