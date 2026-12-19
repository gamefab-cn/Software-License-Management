using LicenGuard.Sdk.Models;

namespace LicenGuard.Sdk.Security;

public static class FingerprintMatcher
{
    public static int MatchScore(string env, FingerprintFactors expected, FingerprintFactors actual)
    {
        var normalizedEnv = (env ?? "PHYSICAL").Trim().ToUpperInvariant();
        if (string.IsNullOrEmpty(normalizedEnv))
        {
            normalizedEnv = "PHYSICAL";
        }

        if (normalizedEnv == "CONTAINER")
        {
            if (!string.IsNullOrEmpty(expected.MachineId) && expected.MachineId == actual.MachineId)
            {
                return 100;
            }
            if (!string.IsNullOrEmpty(expected.BoardUuid) && expected.BoardUuid == actual.BoardUuid)
            {
                return 100;
            }
            return 0;
        }

        if (normalizedEnv == "VM")
        {
            var score = 0;
            if (!string.IsNullOrEmpty(expected.VmUuid) && expected.VmUuid == actual.VmUuid)
            {
                score += 60;
            }
            else if (!string.IsNullOrEmpty(expected.BoardUuid) && expected.BoardUuid == actual.BoardUuid)
            {
                score += 60;
            }
            if (!string.IsNullOrEmpty(expected.DiskSerial) && expected.DiskSerial == actual.DiskSerial)
            {
                score += 20;
            }
            if (!string.IsNullOrEmpty(expected.CpuSig) && expected.CpuSig == actual.CpuSig)
            {
                score += 20;
            }
            return score;
        }

        // PHYSICAL
        var physScore = 0;
        if (!string.IsNullOrEmpty(expected.BoardUuid) && expected.BoardUuid == actual.BoardUuid)
        {
            physScore += 35;
        }
        if (!string.IsNullOrEmpty(expected.DiskSerial) && expected.DiskSerial == actual.DiskSerial)
        {
            physScore += 25;
        }
        if (!string.IsNullOrEmpty(expected.CpuSig) && expected.CpuSig == actual.CpuSig)
        {
            physScore += 20;
        }
        if (expected.MacSet.Count > 0 && actual.MacSet.Count > 0)
        {
            var set = new HashSet<string>(expected.MacSet, StringComparer.Ordinal);
            if (actual.MacSet.Any(m => !string.IsNullOrEmpty(m) && set.Contains(m)))
            {
                physScore += 20;
            }
        }
        return physScore;
    }
}
