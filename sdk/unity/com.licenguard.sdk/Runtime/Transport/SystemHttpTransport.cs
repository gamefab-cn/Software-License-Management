using System;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LicenGuard.Unity.Transport
{
    public sealed class SystemHttpTransport : ILicenGuardHttpTransport, IDisposable
    {
        private readonly HttpClient _http;
        private readonly bool _ownsClient;

        public SystemHttpTransport(HttpClient httpClient = null)
        {
            if (httpClient != null)
            {
                _http = httpClient;
                _ownsClient = false;
            }
            else
            {
                _http = new HttpClient
                {
                    Timeout = TimeSpan.FromSeconds(15)
                };
                _ownsClient = true;
            }
        }

        public async Task<string> PostJsonAsync(string url, string jsonBody, CancellationToken ct)
        {
            using (var content = new StringContent(jsonBody ?? "{}", Encoding.UTF8, "application/json"))
            using (var resp = await _http.PostAsync(url, content, ct).ConfigureAwait(false))
            {
                // Return body even for 4xx/5xx because LicenGuard signs error envelopes too.
                return await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            }
        }

        public void Dispose()
        {
            if (_ownsClient)
            {
                _http.Dispose();
            }
        }
    }
}
