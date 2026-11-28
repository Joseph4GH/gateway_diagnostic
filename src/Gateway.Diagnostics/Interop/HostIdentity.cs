using System.Diagnostics;
using System.Security.Principal;

namespace Gateway.Diagnostics.Interop;

internal enum ElevationType
{
    Unknown = 0,
    Default = 1,
    Full = 2,
    Limited = 3
}

/// <summary>当前进程身份信息。注意：UAC 下 IsInRole(Administrator) 恒为 false，必须用 TokenElevationType。</summary>
internal static class HostIdentity
{
    public static string Identity
    {
        get
        {
            try
            {
                using var id = WindowsIdentity.GetCurrent();
                return id.Name ?? Environment.UserName;
            }
            catch
            {
                return Environment.UserName;
            }
        }
    }

    public static ElevationType Elevation
    {
        get
        {
            var handle = IntPtr.Zero;
            try
            {
                if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(),
                        NativeMethods.TOKEN_QUERY, out handle))
                    return ElevationType.Unknown;

                if (!NativeMethods.GetTokenInformation(handle, 18 /* TokenElevationType */, out var value,
                        sizeof(int), out _))
                    return ElevationType.Unknown;

                return value switch
                {
                    1 => ElevationType.Default,
                    2 => ElevationType.Full,
                    3 => ElevationType.Limited,
                    _ => ElevationType.Unknown
                };
            }
            catch
            {
                return ElevationType.Unknown;
            }
            finally
            {
                if (handle != IntPtr.Zero) NativeMethods.CloseHandle(handle);
            }
        }
    }

    /// <summary>是否已提权（Limited 与 Default 都算未提权）。</summary>
    public static bool IsElevated => Elevation == ElevationType.Full;

    public static string ElevationText => Elevation switch
    {
        ElevationType.Full => "Full（已提权）",
        ElevationType.Limited => "Limited（管理员但被 UAC 过滤）",
        ElevationType.Default => "Default（标准用户）",
        _ => "Unknown"
    };

    public static int SessionId
    {
        get
        {
            try
            {
                return Process.GetCurrentProcess().SessionId;
            }
            catch
            {
                return -1;
            }
        }
    }

    public static bool IsRemoteSession => NativeMethods.GetSystemMetrics(NativeMethods.SM_REMOTESESSION) != 0;

    /// <summary>操作系统版本（RtlGetVersion 不受兼容性垫片影响）。</summary>
    public static (int major, int minor, int build, string name) OsVersion()
    {
        var info = new NativeMethods.RTL_OSVERSIONINFOEX { dwOSVersionInfoSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.RTL_OSVERSIONINFOEX>() };
        try
        {
            NativeMethods.RtlGetVersion(ref info);
        }
        catch
        {
            var v = Environment.OSVersion.Version;
            return (v.Major, v.Minor, v.Build, Environment.OSVersion.VersionString);
        }

        var name = (info.dwMajorVersion, info.dwMinorVersion) switch
        {
            (10, _) => info.dwBuildNumber >= 22000 ? "Windows 11" : "Windows 10",
            (6, 3) => "Windows 8.1",
            (6, 2) => "Windows 8",
            (6, 1) => "Windows 7",
            (6, 0) => "Windows Vista",
            _ => $"Windows {info.dwMajorVersion}.{info.dwMinorVersion}"
        };

        return ((int)info.dwMajorVersion, (int)info.dwMinorVersion, (int)info.dwBuildNumber, name);
    }
}
