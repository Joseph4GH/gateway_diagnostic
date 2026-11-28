using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Gateway.Diagnostics.Reporting;

/// <summary>机器指纹：SHA256(MachineGuid + 首个物理网卡 MAC) 前 16 位，可关联同一台机器但不能反推机器。</summary>
public static partial class MachineFingerprint
{
    public static string Compute()
    {
        var guid = ReadMachineGuid() ?? Environment.MachineName;
        var mac = ReadFirstMac() ?? "no-mac";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(guid + "|" + mac));
        return Convert.ToHexString(hash)[..16].ToLowerInvariant();
    }

    private static string? ReadMachineGuid()
    {
        try
        {
            using var key = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine,
                Microsoft.Win32.RegistryView.Registry64);
            using var sub = key.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
            return sub?.GetValue("MachineGuid") as string;
        }
        catch
        {
            return null;
        }
    }

    private static string? ReadFirstMac()
    {
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType is System.Net.NetworkInformation.NetworkInterfaceType.Loopback
                    or System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                var mac = nic.GetPhysicalAddress().ToString();
                if (!string.IsNullOrWhiteSpace(mac) && mac != "000000000000") return mac;
            }
        }
        catch
        {
            // ignore
        }

        return null;
    }

    [GeneratedRegex("[^0-9A-Fa-f]")]
    private static partial Regex NonHex();
}
