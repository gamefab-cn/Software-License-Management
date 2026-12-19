using System.Text.Json;

namespace LicenGuard.Sdk.Security;

public sealed class TombstoneStore
{
    private readonly string _filePath;

    public TombstoneStore(string storageDir, string productCode)
    {
        Directory.CreateDirectory(storageDir);
        var safeProd = string.Concat(productCode.Select(c => char.IsLetterOrDigit(c) ? c : '_'));
        _filePath = Path.Combine(storageDir, $".tombstones_{safeProd}.json");
    }

    public void MarkDeactivated(string licId, string activationId, int revision)
    {
        var list = LoadAll();
        var key = $"{licId}:{activationId}:{revision}";
        if (!list.Contains(key))
        {
            list.Add(key);
            File.WriteAllText(_filePath, JsonSerializer.Serialize(list));
        }
    }

    public bool IsTombstoned(string licId, string activationId, int revision)
    {
        var list = LoadAll();
        return list.Contains($"{licId}:{activationId}:{revision}");
    }

    private HashSet<string> LoadAll()
    {
        if (!File.Exists(_filePath))
        {
            return new HashSet<string>(StringComparer.Ordinal);
        }
        try
        {
            var items = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(_filePath));
            return items is null ? new HashSet<string>(StringComparer.Ordinal) : new HashSet<string>(items, StringComparer.Ordinal);
        }
        catch
        {
            return new HashSet<string>(StringComparer.Ordinal);
        }
    }
}
