using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LicenGuard.Sdk.Crypto;

public static class CanonicalJson
{
    private static readonly JsonSerializerOptions CompactOptions = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static byte[] Canonicalize<T>(T value)
    {
        var json = JsonSerializer.Serialize(value, CompactOptions);
        return CanonicalizeRawJson(json);
    }

    public static byte[] CanonicalizeRawJson(string rawJson)
    {
        var node = JsonNode.Parse(rawJson);
        var sorted = SortNode(node);
        var canonical = sorted is null ? "null" : sorted.ToJsonString(CompactOptions);
        return Encoding.UTF8.GetBytes(canonical);
    }

    private static JsonNode? SortNode(JsonNode? node)
    {
        if (node is null)
        {
            return null;
        }

        if (node is JsonObject obj)
        {
            var sortedObj = new JsonObject();
            foreach (var kv in obj.OrderBy(p => p.Key, StringComparer.Ordinal))
            {
                sortedObj[kv.Key] = SortNode(kv.Value?.DeepClone());
            }
            return sortedObj;
        }

        if (node is JsonArray arr)
        {
            var sortedArr = new JsonArray();
            foreach (var item in arr)
            {
                sortedArr.Add(SortNode(item?.DeepClone()));
            }
            return sortedArr;
        }

        return node.DeepClone();
    }
}
