namespace LicenGuard.Sdk.Models;

public sealed class SdkConfig
{
    public required string ProductCode { get; init; }
    public string ServerUrl { get; init; } = "http://localhost:8080";
    public string AppVersion { get; init; } = "1.0.0";
    public string SdkVersion { get; init; } = "1.0.0-csharp";
    public DateTimeOffset? AppBuildTime { get; init; }
    public string EnvironmentType { get; init; } = "PHYSICAL"; // PHYSICAL / VM / CONTAINER
    public Dictionary<string, string> PublicKeyring { get; init; } = new(StringComparer.Ordinal);
    public string StorageDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "LicenGuard");
    public string HwmSecretSalt { get; init; } = "licenguard-hwm-local-integrity-v1";
    public int ClockSkewToleranceSeconds { get; init; } = 600;
    public Func<DateTimeOffset>? ClockProvider { get; init; }
    public Func<FingerprintFactors>? FingerprintProvider { get; init; }
}
