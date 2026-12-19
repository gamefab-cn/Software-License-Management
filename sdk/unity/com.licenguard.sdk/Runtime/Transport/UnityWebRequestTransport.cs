#if UNITY_2020_1_OR_NEWER
using System;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using UnityEngine.Networking;

namespace LicenGuard.Unity.Transport
{
    public sealed class UnityWebRequestTransport : ILicenGuardHttpTransport
    {
        private readonly int _timeoutSeconds;

        public UnityWebRequestTransport(int timeoutSeconds = 15)
        {
            _timeoutSeconds = timeoutSeconds > 0 ? timeoutSeconds : 15;
        }

        public Task<string> PostJsonAsync(string url, string jsonBody, CancellationToken ct)
        {
            var tcs = new TaskCompletionSource<string>();
            byte[] bodyBytes = Encoding.UTF8.GetBytes(jsonBody ?? "{}");

            var req = new UnityWebRequest(url, UnityWebRequest.kHttpVerbPOST);
            req.uploadHandler = new UploadHandlerRaw(bodyBytes);
            req.downloadHandler = new DownloadHandlerBuffer();
            req.SetRequestHeader("Content-Type", "application/json");
            req.timeout = _timeoutSeconds;

            CancellationTokenRegistration reg = default(CancellationTokenRegistration);
            if (ct.CanBeCanceled)
            {
                reg = ct.Register(() =>
                {
                    try { req.Abort(); } catch { }
                    tcs.TrySetCanceled(ct);
                });
            }

            var op = req.SendWebRequest();
            op.completed += _ =>
            {
                try
                {
                    reg.Dispose();
                    if (ct.IsCancellationRequested)
                    {
                        tcs.TrySetCanceled(ct);
                        return;
                    }

                    string text = req.downloadHandler != null ? req.downloadHandler.text : string.Empty;
                    if (req.result == UnityWebRequest.Result.ConnectionError ||
                        req.result == UnityWebRequest.Result.DataProcessingError)
                    {
                        tcs.TrySetException(new HttpRequestException("UnityWebRequest network error: " + req.error));
                        return;
                    }

                    // For Success or ProtocolError (4xx/5xx signed error envelope), return body so Rust verifies it.
                    if (!string.IsNullOrEmpty(text))
                    {
                        tcs.TrySetResult(text);
                    }
                    else
                    {
                        tcs.TrySetException(new HttpRequestException("Empty HTTP response: " + req.error));
                    }
                }
                catch (Exception ex)
                {
                    tcs.TrySetException(ex);
                }
                finally
                {
                    req.Dispose();
                }
            };

            return tcs.Task;
        }
    }
}
#endif
