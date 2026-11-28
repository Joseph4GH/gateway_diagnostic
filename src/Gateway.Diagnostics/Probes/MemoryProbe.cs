using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Microsoft.Win32;

namespace Gateway.Diagnostics.Probes;

/// <summary>内存：物理总量、可用量、页面文件（禁用即阻塞，内存耗尽会直接被系统杀进程）。</summary>
public sealed class MemoryProbe : ProbeBase
{
    public override string Id => "probe.memory";
    public override string Category => "memory";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(8);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var status = new NativeMethods.MEMORYSTATUSEX { dwLength = (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.MEMORYSTATUSEX>() };
        if (!NativeMethods.GlobalMemoryStatusEx(ref status))
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Error("mem.total", "GlobalMemoryStatusEx 调用失败", tag),
                Outcome.Error("mem.avail", "GlobalMemoryStatusEx 调用失败", tag),
                Outcome.Error("mem.pagefile", "GlobalMemoryStatusEx 调用失败", tag)
            ]);
        }

        var totalGb = Math.Round(status.ullTotalPhys / 1024d / 1024d / 1024d, 1);
        var availGb = Math.Round(status.ullAvailPhys / 1024d / 1024d / 1024d, 1);
        var loadPercent = status.dwMemoryLoad;

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
        [
            Outcome.Pass("mem.total", $"物理内存 {totalGb} GB", value: totalGb, unit: "GB", scope: tag),
            Outcome.Pass("mem.avail", $"可用物理内存 {availGb} GB（已用 {loadPercent}%）", value: availGb, unit: "GB", scope: tag),
            CheckPagefile(tag, status.ullTotalPageFile)
        ]);
    }

    private static ProbeOutcome CheckPagefile(string tag, ulong totalPageFileBytes)
    {
        const string memoryKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management";
        var totalPageFileMb = totalPageFileBytes / 1024d / 1024d;
        var automatic = ProbeUtil.ReadRegistryInt(RegistryHive.LocalMachine, RegistryView.Registry64,
            memoryKey, "AutomaticManagedPagefile");

        string[] entries = [];
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(memoryKey);
            if (key?.GetValue("PagingFiles") is string[] values) entries = values;
            else if (key?.GetValue("PagingFiles") is string single && !string.IsNullOrWhiteSpace(single))
                entries = single.Split(';', StringSplitOptions.RemoveEmptyEntries);
        }
        catch
        {
            // 读不到就靠性能信息兜底
        }

        if (automatic == 1)
        {
            return Outcome.Pass("mem.pagefile",
                $"页面文件由系统管理（提交上限约 {totalPageFileMb:0} MB）", key: "ok", scope: tag);
        }

        if (entries.Length == 0 || entries.All(e => e.Trim().StartsWith("0") || e.Contains(" 0 0")))
        {
            return Outcome.Fail("mem.pagefile",
                "页面文件已被禁用（PagingFiles 为空/0）",
                advice: "禁用页面文件后，内存峰值会被系统直接判定为提交失败并杀进程，表现为「程序被系统杀掉、数据丢失」",
                fix: @"wmic pagefileset where name=""C:\\pagefile.sys"" set InitialSize=4096,MaximumSize=8192",
                blocker: true, key: "disabled", scope: tag);
        }

        // 解析 "<路径> <初始MB> <最大MB>"
        var maxMb = 0d;
        foreach (var entry in entries)
        {
            var parts = entry.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 3 && double.TryParse(parts[^1], out var max)) maxMb += max;
        }

        if (maxMb is > 0 and < 2048)
        {
            return Outcome.Warn("mem.pagefile", $"页面文件偏小（最大 {maxMb:0} MB）",
                advice: "建议至少 4GB 或交给系统自动管理", key: "small", scope: tag);
        }

        return Outcome.Pass("mem.pagefile",
            maxMb > 0 ? $"页面文件最大 {maxMb:0} MB（提交上限约 {totalPageFileMb:0} MB）" : "页面文件存在",
            key: "ok", scope: tag);
    }
}
