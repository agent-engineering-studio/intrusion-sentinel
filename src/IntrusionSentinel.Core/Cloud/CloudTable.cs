using System.Globalization;
using System.Text.Json;

namespace IntrusionSentinel.Core.Cloud;

/// <summary>The answer of the query API was not the documented one.</summary>
public sealed class CloudAnswerException(string message) : Exception(message);

/// <summary>One row, read by column name. A missing column is an error: an empty answer must never come from a renamed column.</summary>
public sealed class CloudRow(IReadOnlyDictionary<string, int> columns, JsonElement cells)
{
    public string Text(string column)
    {
        var cell = Cell(column);
        return cell.ValueKind switch
        {
            JsonValueKind.String => cell.GetString() ?? "",
            JsonValueKind.Null => "",
            _ => cell.GetRawText(),
        };
    }

    public long Number(string column)
    {
        var cell = Cell(column);
        if (cell.ValueKind == JsonValueKind.Null) return 0;
        if (cell.ValueKind == JsonValueKind.Number) return cell.TryGetInt64(out var n) ? n : (long)cell.GetDouble();
        return long.TryParse(Text(column), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : 0;
    }

    public DateTimeOffset? Time(string column) =>
        DateTimeOffset.TryParse(Text(column), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var at) ? at : null;

    private JsonElement Cell(string column) =>
        columns.TryGetValue(column, out var i) && i < cells.GetArrayLength() ? cells[i] : throw new CloudAnswerException($"no column '{column}' in the answer");
}

/// <summary>The first table of the query API's JSON answer. <c>Partial</c>: Azure says the result is not complete.</summary>
public sealed record CloudTable(IReadOnlyList<CloudRow> Rows, bool Partial)
{
    public static CloudTable Parse(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("tables", out var tables) || tables.ValueKind != JsonValueKind.Array || tables.GetArrayLength() == 0)
                throw new CloudAnswerException("no table in the answer");
            var table = tables[0].Clone();
            var columns = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var c in table.GetProperty("columns").EnumerateArray()) columns[c.GetProperty("name").GetString() ?? ""] = columns.Count;
            var rows = table.GetProperty("rows").EnumerateArray().Select(r =>
                r.ValueKind == JsonValueKind.Array ? new CloudRow(columns, r) : throw new CloudAnswerException("a row is not a list")).ToList();
            return new CloudTable(rows, root.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.Object);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new CloudAnswerException("the answer is not the documented JSON");
        }
    }
}
