using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using LicenGuard.Sdk.Models;
using Microsoft.Win32;

namespace LicenGuard.Sdk.Security;

public static class HardwareFingerprintCollector
{
    public static string ComputeFactorHash(string productCode, string factorName, string rawValue)
    {
        var normalized = (rawValue ?? string.Empty).Trim().ToUpperInvariant();
        var key = Encoding.UTF8.GetBytes($"{productCode}:{factorName}");
        var msg = Encoding.UTF8.GetBytes(normalized);
        var hash = HMACSHA256.HashData(key, msg);
        return "sha256:" + Convert.ToHexStringLower(hash);
    }

    public static FingerprintFactors Collect(string productCode, string env = "PHYSICAL")
    {
        var boardRaw = GetBoardOrMachineUuid();
        var diskRaw = GetSystemDiskIdentifier();
        var cpuRaw = GetCpuSignature();
        var macsRaw = GetPhysicalMacAddresses();

        var macHashes = macsRaw
            .Select(m => ComputeFactorHash(productCode, "mac", m))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToList();

        var factors = new FingerprintFactors
        {
            BoardUuid = ComputeFactorHash(productCode, "board_uuid", boardRaw),
            DiskSerial = ComputeFactorHash(productCode, "disk_serial", diskRaw),
            CpuSig = ComputeFactorHash(productCode, "cpu_sig", cpuRaw),
            MacSet = macHashes
        };

        var upperEnv = env.Trim().ToUpperInvariant();
        if (upperEnv == "VM")
        {
            factors.VmUuid = factors.BoardUuid;
        }
        else if (upperEnv == "CONTAINER")
        {
            factors.MachineId = ComputeFactorHash(productCode, "machine_id", GetContainerMachineId(boardRaw));
        }

        return factors;
    }

    private static string GetBoardOrMachineUuid()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            try
            {
                using var key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                    .OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                var guid = key?.GetValue("MachineGuid")?.ToString();
                if (!string.IsNullOrWhiteSpace(guid))
                {
                    return guid;
                }
            }
            catch
            {
                // Fallback below
            }
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            foreach (var path in new[] { "/sys/class/dmi/id/product_uuid", "/etc/machine-id" })
            {
                try
                {
                    if (File.Exists(path))
                    {
                        var text = File.ReadAllText(path).Trim();
                        if (!string.IsNullOrWhiteSpace(text))
                        {
                            return text;
                        }
                    }
                }
                catch
                {
                    // Ignore permission errors on restricted DMI files
                }
            }
        }

        return $"{Environment.MachineName}|{RuntimeInformation.OSArchitecture}";
    }

    private static string GetSystemDiskIdentifier()
    {
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory);
            if (!string.IsNullOrEmpty(root))
            {
                var drive = new DriveInfo(root);
                return $"{drive.Name}|{drive.DriveFormat}|{drive.TotalSize}";
            }
        }
        catch
        {
            // Fallback
        }
        return $"{Environment.MachineName}|DISK_DEFAULT";
    }

    private static string GetCpuSignature()
    {
        var arch = RuntimeInformation.ProcessArchitecture.ToString();
        var cores = Environment.ProcessorCount;
        var id = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER")
                 ?? Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE")
                 ?? RuntimeInformation.OSArchitecture.ToString();
        return $"{arch}|{cores}|{id}";
    }

    private static List<string> GetPhysicalMacAddresses()
    {
        var results = new List<string>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                var desc = (nic.Description + " " + nic.Name).ToLowerInvariant();
                if (desc.Contains("virtual") || desc.Contains("vmware") || desc.Contains("hyper-v") ||
                    desc.Contains("veth") || desc.Contains("docker") || desc.Contains("tailscale") ||
                    desc.Contains("tap-") || desc.Contains("tun"))
                {
                    continue;
                }

                var mac = nic.GetPhysicalAddress().ToString();
                if (!string.IsNullOrWhiteSpace(mac) && mac.Length >= 12)
                {
                    results.Add(mac);
                }
            }
        }
        catch
        {
            // Ignore network enumeration issues
        }

        if (results.Count == 0)
        {
            results.Add("000000000000");
        }
        return results;
    }

    private static string GetContainerMachineId(string fallback)
    {
        try
        {
            if (File.Exists("/etc/machine-id"))
            {
                return File.ReadAllText("/etc/machine-id").Trim();
            }
        }
        catch
        {
            // Ignore
        }
        return fallback;
    }
}
