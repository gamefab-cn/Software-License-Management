using System.Text;
using System.Text.Json;
using LicenGuard.Sdk.Models;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;

namespace LicenGuard.Sdk.Crypto;

public static class Ed25519Verifier
{
    public const string TokenPrefix = "LG1";
    public const string DomainLicenseSign = "licenguard.v1:";
    public const string DomainEnvelopeSign = "licenguard.env.v1:";
    private const string PemLicenseBegin = "-----BEGIN LICENGUARD LICENSE-----";
    private const string PemLicenseEnd = "-----END LICENGUARD LICENSE-----";

    public static Ed25519PublicKeyParameters ParsePublicKey(string rawOrPem)
    {
        var trimmed = rawOrPem.Trim();
        if (trimmed.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal))
        {
            using var reader = new StringReader(trimmed);
            var pemReader = new PemReader(reader);
            var pemObj = pemReader.ReadPemObject()
                ?? throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Invalid PEM public key");
            var keyParam = PublicKeyFactory.CreateKey(pemObj.Content);
            if (keyParam is Ed25519PublicKeyParameters edPub)
            {
                return edPub;
            }
            throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Public key is not Ed25519");
        }

        byte[] rawBytes;
        try
        {
            rawBytes = Convert.FromBase64String(trimmed);
        }
        catch
        {
            rawBytes = Base64UrlDecode(trimmed);
        }

        if (rawBytes.Length != 32)
        {
            throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, $"Invalid Ed25519 public key length: {rawBytes.Length}");
        }

        return new Ed25519PublicKeyParameters(rawBytes, 0);
    }

    public static bool VerifyRaw(string publicKeyRawOrPem, byte[] message, byte[] signature)
    {
        var pubKey = ParsePublicKey(publicKeyRawOrPem);
        var signer = new Ed25519Signer();
        signer.Init(false, pubKey);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.VerifySignature(signature);
    }

    public static string UnwrapPem(string input)
    {
        var trimmed = input.Trim();
        if (!trimmed.Contains(PemLicenseBegin, StringComparison.Ordinal))
        {
            return trimmed;
        }

        var sb = new StringBuilder();
        using var sr = new StringReader(trimmed);
        while (sr.ReadLine() is { } line)
        {
            var l = line.Trim();
            if (string.IsNullOrEmpty(l) || l == PemLicenseBegin || l == PemLicenseEnd || l.StartsWith("-----", StringComparison.Ordinal))
            {
                continue;
            }
            sb.Append(l);
        }
        return sb.ToString();
    }

    public static LicensePayload VerifyLicenseToken(IReadOnlyDictionary<string, string> keyring, string rawOrPemToken)
    {
        var token = UnwrapPem(rawOrPemToken);
        var parts = token.Split('.');
        if (parts.Length != 3 || parts[0] != TokenPrefix)
        {
            throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Malformed LG1 license token");
        }

        var payloadBytes = Base64UrlDecode(parts[1]);
        var sigBytes = Base64UrlDecode(parts[2]);

        var payload = JsonSerializer.Deserialize<LicensePayload>(payloadBytes)
            ?? throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Failed to deserialize license payload");

        if (!keyring.TryGetValue(payload.Kid, out var pubKey))
        {
            throw new LicenseException(ErrorCodes.KeyNotFound, $"Untrusted key id '{payload.Kid}'");
        }

        var domainBytes = Encoding.UTF8.GetBytes(DomainLicenseSign);
        var msg = new byte[domainBytes.Length + payloadBytes.Length];
        Buffer.BlockCopy(domainBytes, 0, msg, 0, domainBytes.Length);
        Buffer.BlockCopy(payloadBytes, 0, msg, domainBytes.Length, payloadBytes.Length);

        if (!VerifyRaw(pubKey, msg, sigBytes))
        {
            throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "License token Ed25519 signature verification failed");
        }

        return payload;
    }

    public static void VerifyResponseEnvelope(IReadOnlyDictionary<string, string> keyring, SignedEnvelope envelope, string expectedNonce)
    {
        if (!string.Equals(envelope.Nonce, expectedNonce, StringComparison.Ordinal))
        {
            throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Envelope nonce mismatch (possible replay or MITM)");
        }

        if (!keyring.TryGetValue(envelope.EnvelopeKid, out var pubKey))
        {
            throw new LicenseException(ErrorCodes.KeyNotFound, $"Untrusted envelope key id '{envelope.EnvelopeKid}'");
        }

        // Reconstruct canonical signing body matching Go's envelopeSigningBody (omit empty message)
        var bodyDict = new SortedDictionary<string, object?>(StringComparer.Ordinal)
        {
            ["code"] = envelope.Code,
            ["envelope_alg"] = envelope.EnvelopeAlg,
            ["envelope_kid"] = envelope.EnvelopeKid,
            ["envelope_version"] = envelope.EnvelopeVersion,
            ["nonce"] = envelope.Nonce,
            ["payload_b64"] = envelope.PayloadB64,
            ["server_time"] = envelope.ServerTime
        };
        if (!string.IsNullOrEmpty(envelope.Message))
        {
            bodyDict["message"] = envelope.Message;
        }

        var canonicalBody = CanonicalJson.Canonicalize(bodyDict);
        var domainBytes = Encoding.UTF8.GetBytes(DomainEnvelopeSign);
        var msg = new byte[domainBytes.Length + canonicalBody.Length];
        Buffer.BlockCopy(domainBytes, 0, msg, 0, domainBytes.Length);
        Buffer.BlockCopy(canonicalBody, 0, msg, domainBytes.Length, canonicalBody.Length);

        var sigBytes = Base64UrlDecode(envelope.EnvelopeSig);
        if (!VerifyRaw(pubKey, msg, sigBytes))
        {
            throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Response envelope Ed25519 signature verification failed");
        }
    }

    public static T DecodeEnvelopePayload<T>(SignedEnvelope envelope)
    {
        var raw = Base64UrlDecode(envelope.PayloadB64);
        return JsonSerializer.Deserialize<T>(raw)
            ?? throw new LicenseException(ErrorCodes.NonceReplayOrSigInvalid, "Empty envelope payload");
    }

    public static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }

    public static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
