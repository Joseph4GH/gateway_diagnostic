using System.Runtime.InteropServices;

namespace Gateway.Diagnostics.Interop;

/// <summary>服务控制管理器原生封装（不依赖 System.ServiceProcess 包）。</summary>
internal static class ServiceNative
{
    public const uint SC_MANAGER_CONNECT = 0x0001;
    public const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;

    public const uint SERVICE_QUERY_CONFIG = 0x0001;
    public const uint SERVICE_QUERY_STATUS = 0x0004;
    public const uint SERVICE_START = 0x0010;
    public const uint SERVICE_STOP = 0x0020;
    public const uint SERVICE_INTERROGATE = 0x0080;

    public const uint SERVICE_ACTIVE = 0x00000001;
    public const uint SERVICE_INACTIVE = 0x00000002;

    public const int SC_STATUS_PROCESS_INFO = 0;

    [StructLayout(LayoutKind.Sequential)]
    public struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct QUERY_SERVICE_CONFIG
    {
        public uint dwServiceType;
        public uint dwStartType;
        public uint dwErrorControl;
        public string lpBinaryPathName;
        public string lpLoadOrderGroup;
        public uint dwTagId;
        public string lpDependencies;
        public string lpServiceStartName;
        public string lpDisplayName;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr OpenService(IntPtr hScManager, string serviceName, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryServiceStatusEx(IntPtr hService, int infoLevel, ref SERVICE_STATUS_PROCESS buffer,
        uint bufferSize, out uint bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryServiceConfig(IntPtr hService, IntPtr buffer, uint bufferSize, out uint bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool StartService(IntPtr hService, uint numArgs, string[]? args);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ControlService(IntPtr hService, uint control, ref SERVICE_STATUS_PROCESS status);

    public static string StartTypeText(uint startType) => startType switch
    {
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "manual",
        4 => "disabled",
        _ => "unknown"
    };

    public static string StateText(uint state) => state switch
    {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown"
    };

    /// <summary>打开服务并返回状态 + 配置；服务不存在时返回 null（不抛异常）。</summary>
    public static ServiceSnapshot? Query(string serviceName)
    {
        var scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return null;

        var svc = IntPtr.Zero;
        try
        {
            // 先只申请 QUERY 权限，避免非管理员直接 AccessDenied 拿不到任何信息
            svc = OpenService(scm, serviceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
            if (svc == IntPtr.Zero)
            {
                // 退回最小权限：至少能读出运行状态
                svc = OpenService(scm, serviceName, SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero) return null;
            }

            var status = new SERVICE_STATUS_PROCESS { };
            var size = (uint)Marshal.SizeOf<SERVICE_STATUS_PROCESS>();
            var snapshot = new ServiceSnapshot { Name = serviceName, QueryConfigDenied = false };

            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, ref status, size, out _))
            {
                snapshot.State = StateText(status.dwCurrentState);
                snapshot.ProcessId = status.dwProcessId;
                snapshot.Win32ExitCode = status.dwWin32ExitCode;
            }
            else
            {
                snapshot.State = "unknown";
            }

            snapshot.ConfigReadable = TryReadConfig(svc, out var config);
            if (snapshot.ConfigReadable && config.HasValue)
            {
                snapshot.StartType = StartTypeText(config.Value.dwStartType);
                snapshot.Account = config.Value.lpServiceStartName;
                snapshot.BinaryPath = config.Value.lpBinaryPathName;
                snapshot.DisplayName = config.Value.lpDisplayName;
            }
            else
            {
                snapshot.QueryConfigDenied = true;
            }

            return snapshot;
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
    }

    private static bool TryReadConfig(IntPtr svc, out QUERY_SERVICE_CONFIG? config)
    {
        config = null;
        var needed = 0u;
        QueryServiceConfig(svc, IntPtr.Zero, 0, out needed);
        if (needed == 0) return false;

        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!QueryServiceConfig(svc, buffer, needed, out _)) return false;
            config = Marshal.PtrToStructure<QUERY_SERVICE_CONFIG>(buffer);
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>申请启停/查询权限，返回可用的控制能力（用于「服务控制权限」探针）。</summary>
    public static (bool query, bool start, bool stop) TestControlRights(string serviceName)
    {
        var scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return (false, false, false);
        try
        {
            var query = TryOpen(scm, serviceName, SERVICE_QUERY_STATUS);
            var start = TryOpen(scm, serviceName, SERVICE_START);
            var stop = TryOpen(scm, serviceName, SERVICE_STOP);
            return (query, start, stop);
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private static bool TryOpen(IntPtr scm, string name, uint access)
    {
        var h = OpenService(scm, name, access);
        if (h == IntPtr.Zero) return false;
        CloseServiceHandle(h);
        return true;
    }
}

internal sealed class ServiceSnapshot
{
    public string Name { get; set; } = "";
    public string? DisplayName { get; set; }
    public string? Account { get; set; }
    public string? BinaryPath { get; set; }
    public string? StartType { get; set; }
    public string State { get; set; } = "unknown";
    public uint ProcessId { get; set; }
    public uint Win32ExitCode { get; set; }
    public bool ConfigReadable { get; set; }
    public bool QueryConfigDenied { get; set; }
}
