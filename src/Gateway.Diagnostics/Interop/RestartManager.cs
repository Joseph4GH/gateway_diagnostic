using System.Runtime.InteropServices;

namespace Gateway.Diagnostics.Interop;

/// <summary>Restart Manager：查出到底哪个进程占着日志/DB 文件（无需管理员）。</summary>
internal static class RestartManager
{
    private const int CchRmSessionKey = 32;
    private const int ErrorMoreData = 234;
    private const int ErrorSuccess = 0;

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public NativeMethods.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;

        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;

        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[]? rgsFilenames,
        uint nApplications, [In] RM_UNIQUE_PROCESS[]? rgApplications, uint nServices, string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo,
        [In, Out] RM_PROCESS_INFO[]? rgAffectedApps, ref uint lpdwRebootReasons);

    public sealed record FileLocker(string File, string AppName, int ProcessId, uint SessionId, bool Restartable);

    /// <summary>返回占用给定文件的进程列表；探查失败返回空列表（不抛异常）。</summary>
    public static IReadOnlyList<FileLocker> GetLockers(IEnumerable<string> files)
    {
        var list = files.Where(File.Exists).Distinct().ToArray();
        if (list.Length == 0) return [];

        var key = Guid.NewGuid().ToString("N")[..CchRmSessionKey];
        if (RmStartSession(out var session, 0, key) != ErrorSuccess) return [];

        try
        {
            if (RmRegisterResources(session, (uint)list.Length, list, 0, null, 0, null) != ErrorSuccess)
                return [];

            var needed = 0u;
            var count = 0u;
            var reasons = 0u;
            var result = RmGetList(session, out needed, ref count, null, ref reasons);
            if (result == ErrorSuccess && needed == 0) return [];
            if (result != ErrorMoreData && result != ErrorSuccess) return [];

            if (needed == 0) return [];
            var infos = new RM_PROCESS_INFO[needed];
            count = needed;
            if (RmGetList(session, out needed, ref count, infos, ref reasons) != ErrorSuccess) return [];

            var lockers = new List<FileLocker>();
            for (var i = 0; i < count && i < infos.Length; i++)
            {
                var info = infos[i];
                if (info.Process.dwProcessId <= 0) continue;
                lockers.Add(new FileLocker(
                    string.Join("; ", list),
                    string.IsNullOrWhiteSpace(info.strAppName) ? "(unknown)" : info.strAppName,
                    info.Process.dwProcessId,
                    info.TSSessionId,
                    info.bRestartable));
            }

            return lockers;
        }
        finally
        {
            RmEndSession(session);
        }
    }
}
