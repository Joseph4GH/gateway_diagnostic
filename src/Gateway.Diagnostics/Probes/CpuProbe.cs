using System.Diagnostics;
using Gateway.Diagnostics.Abstractions;

namespace Gateway.Diagnostics.Probes;

/// <summary>CPU 轻量项：逻辑核心数（服务侧也跑）。</summary>
public sealed class CpuProbe : ProbeBase
{
    public override string Id => "probe.cpu";
    public override string Category => "cpu";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(5);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var cores = Environment.ProcessorCount;
        var name = CpuBenchmark.ProcessorName();
        return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
        [
            Outcome.Pass("cpu.cores", $"{cores} 个逻辑核心" + (name is null ? "" : $"｜{name}"),
                value: cores, unit: "core", scope: Tag(ctx))
        ]);
    }
}

/// <summary>CPU 基准：单线程相对分 + 持续降频比。中文系统上不能用 PerformanceCounter，这里用自建微基准。</summary>
public sealed class CpuBenchmarkProbe : ProbeBase
{
    public override string Id => "probe.cpu.bench";
    public override string Category => "cpu";
    public override ProbeGroup Group => ProbeGroup.CpuIntensive;
    public override ProbeContextScope Scope => ProbeContextScope.UserSession;
    public override TimeSpan Timeout => TimeSpan.FromSeconds(40);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        if (ctx.Options.DisableBenchmarks)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Skip("cpu.single_thread", "已禁用 CPU 基准（--no-bench）", tag),
                Outcome.Skip("cpu.sustained_ratio", "已禁用 CPU 基准（--no-bench）", tag)
            ]);
        }

        var baseline = ctx.Options.CpuBaselineOpsPerMs > 0
            ? ctx.Options.CpuBaselineOpsPerMs
            : 150_000;

        // 1 秒热身/峰值
        var burst = CpuBenchmark.Measure(TimeSpan.FromSeconds(1), ct);

        // 持续段：深度 10s / 快速 3s（跳过前 1 秒，避免把冷启动算进去）
        var sustainedWindow = ctx.Options.Mode == CheckMode.Deep
            ? TimeSpan.FromSeconds(10)
            : TimeSpan.FromSeconds(3);
        CpuBenchmark.Measure(TimeSpan.FromSeconds(1), ct);
        var sustained = CpuBenchmark.Measure(sustainedWindow, ct);

        var score = burst.OpsPerMs / baseline * 100.0;
        var ratio = burst.OpsPerMs <= 0 ? 0 : sustained.OpsPerMs / burst.OpsPerMs;

        var scoreOutcome = score >= 70
            ? Outcome.Pass("cpu.single_thread", $"单线程基准 {score:0} 分（基准机=100，{burst.OpsPerMs:0} ops/ms）",
                value: Math.Round(score, 1), unit: "score", scope: tag)
            : Outcome.Warn("cpu.single_thread",
                $"单线程基准 {score:0} 分（基准机=100，{burst.OpsPerMs:0} ops/ms），低于建议值 70 分",
                advice: "配置下发/协议解析都吃单线程性能；CPU 过老会整体变慢，考虑更换或降低采集频率",
                value: Math.Round(score, 1), unit: "score", scope: tag);

        var ratioOutcome = ratio >= 0.80
            ? Outcome.Pass("cpu.sustained_ratio", $"持续降频比 {ratio:0.00}（10s÷1s 吞吐）",
                value: Math.Round(ratio, 2), unit: "ratio", scope: tag)
            : Outcome.Warn("cpu.sustained_ratio",
                $"持续降频比 {ratio:0.00}（10s÷1s 吞吐），存在明显降频/抢占",
                advice: "散热不良或电源计划节能会导致长期降频，表现为运行几小时后配置下发变慢；清理风扇、改高性能电源计划",
                value: Math.Round(ratio, 2), unit: "ratio", scope: tag);

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>([scoreOutcome, ratioOutcome]);
    }
}

internal static class CpuBenchmark
{
    private static double _sink;

    public sealed record Measurement(double OpsPerMs, double ElapsedMs);

    public static Measurement Measure(TimeSpan duration, CancellationToken ct)
    {
        long ops = 0;
        double acc = 1.0;
        var x = 1;
        var sw = Stopwatch.StartNew();
        var deadlineTicks = duration.Ticks * Stopwatch.Frequency / TimeSpan.TicksPerSecond;

        while (sw.ElapsedTicks < deadlineTicks)
        {
            ct.ThrowIfCancellationRequested();
            for (var i = 0; i < 2000; i++)
            {
                x = unchecked(x * 1103515245 + 12345);
                acc += Math.Sqrt((i & 0xFF) + acc * 0.0001);
                if ((i & 0x3FF) == 0) acc = acc > 1e6 ? 1.0 : acc;
            }

            ops += 2000;
        }

        sw.Stop();
        _sink = acc + x; // 防止被 JIT 优化掉
        var elapsedMs = sw.Elapsed.TotalMilliseconds;
        return new Measurement(elapsedMs <= 0 ? 0 : ops / elapsedMs, elapsedMs);
    }

    public static string? ProcessorName()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
            return key?.GetValue("ProcessorNameString") as string;
        }
        catch
        {
            return null;
        }
    }
}
