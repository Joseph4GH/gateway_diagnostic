using System.Runtime.InteropServices;

namespace Gateway.Diagnostics.Runtime;

/// <summary>
/// 系统整体 CPU 占用采样（GetSystemTimes，不用本地化的性能计数器）。
/// 用途：体检时若系统负载很高，结果偏保守，需要在报告里加黄条提示。
/// </summary>
public static class CpuLoad
{
    public static double Sample(TimeSpan window)
    {
        try
        {
            if (!Interop.NativeMethods.GetSystemTimes(out var idle1, out var kernel1, out var user1)) return -1;

            Thread.Sleep((int)Math.Clamp(window.TotalMilliseconds, 100, 2000));

            if (!Interop.NativeMethods.GetSystemTimes(out var idle2, out var kernel2, out var user2)) return -1;

            var idle = (double)(idle2.ToUInt64() - idle1.ToUInt64());
            var kernel = (double)(kernel2.ToUInt64() - kernel1.ToUInt64());
            var user = (double)(user2.ToUInt64() - user1.ToUInt64());

            var total = kernel + user; // kernel 已含 idle
            if (total <= 0) return -1;
            var busy = total - idle;
            return Math.Round(Math.Clamp(busy / total * 100, 0, 100), 1);
        }
        catch
        {
            return -1;
        }
    }
}
