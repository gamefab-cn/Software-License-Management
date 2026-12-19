using System.Threading;
using System.Threading.Tasks;

namespace LicenGuard.Unity.Transport
{
    /// <summary>
    /// Abstracts HTTP POST transport so Unity builds can use UnityWebRequest (Android/IL2CPP friendly)
    /// while headless .NET test runners can use HttpClient.
    /// Note: Throws on transport/network failure so the SDK can safely enter grace-period fallback.
    /// Non-2xx JSON signed error envelopes MUST still be returned as strings for Rust signature verification.
    /// </summary>
    public interface ILicenGuardHttpTransport
    {
        Task<string> PostJsonAsync(string url, string jsonBody, CancellationToken ct);
    }
}
