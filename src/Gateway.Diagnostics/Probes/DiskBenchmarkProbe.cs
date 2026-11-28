using Gateway.Diagnostics.Abstractions;

namespace Gateway.Diagnostics.Probes;

/// <summary>磁盘基准（顺序写 + 4K 随机写 p95）。仅交互式会话执行，服务侧不跑，避免与业务 IO 争抢。</summary>
public sealed class DiskBenchmarkProbe : ProbeBase
{
    public override string Id => "probe.disk.bench";
    public override string Category => "disk";
    public override ProbeGroup Group => ProbeGroup.DiskHeavy;
    public override ProbeContextScope Scope => ProbeContextScope.UserSession;
    public override TimeSpan Timeout => TimeSpan.FromSeconds(60);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);

        if (ctx.Options.DisableBenchmarks)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Skip("disk.seq_write", "已禁用磁盘基准（--no-bench）", tag),
                Outcome.Skip("disk.rand4k_p95", "已禁用磁盘基准（--no-bench）", tag)
            ]);
        }

        var dataDir = ctx.Options.DataDirectory;
        var target = dataDir;
        var reason = "数据目录";
        if (ProbeUtil.ClassifyPath(dataDir) != PathKind.LocalFixed || !ProbeUtil.CanWrite(dataDir))
        {
            target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Gateway", "diag");
            reason = "本地临时目录（数据目录不可写或不在本地固定盘，真实 IO 由权限/位置项判定）";
        }

        var free = ProbeUtil.GetFreeSpaceGb(target);
        var needed = ctx.Options.Mode == CheckMode.Deep ? 70 : 40;
        if (free.HasValue && free.Value < 2)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Skip("disk.seq_write", $"剩余空间仅 {free:0.##} GB（<2GB），跳过写入基准以免把盘写满", tag),
                Outcome.Skip("disk.rand4k_p95", $"剩余空间仅 {free:0.##} GB（<2GB），跳过写入基准以免把盘写满", tag)
            ]);
        }

        ct.ThrowIfCancellationRequested();
        var result = DiskBenchmark.Run(target, ctx.Options.Mode == CheckMode.Deep);
        var note = result.Note is null ? "" : $"｜{result.Note}";
        _ = needed;

        var seq = result.SeqWriteMbps.HasValue
            ? (result.SeqWriteMbps.Value >= 200
                ? Outcome.Pass("disk.seq_write", $"{reason}顺序写 {result.SeqWriteMbps:0.#} MB/s{note}",
                    value: result.SeqWriteMbps, unit: "MB/s", scope: tag)
                : Outcome.Warn("disk.seq_write", $"{reason}顺序写 {result.SeqWriteMbps:0.#} MB/s{note}",
                    advice: "顺序写低于 80MB/s 时，大批历史数据导入会非常慢；检查是否机械盘/网络盘/杀软实时扫描",
                    value: result.SeqWriteMbps, unit: "MB/s", scope: tag))
            : Outcome.Error("disk.seq_write", "顺序写基准未能完成" + note, tag);

        var rand = result.Random4kP95Ms.HasValue
            ? (result.Random4kP95Ms.Value <= 5
                ? Outcome.Pass("disk.rand4k_p95", $"{reason}4K 随机写 p95 {result.Random4kP95Ms:0.##} ms{note}",
                    value: result.Random4kP95Ms, unit: "ms", scope: tag)
                : Outcome.Warn("disk.rand4k_p95", $"{reason}4K 随机写 p95 {result.Random4kP95Ms:0.##} ms{note}",
                    advice: "4K 随机写 p95 >20ms 时 SQLite 提交会明显卡顿（历史数据拉取卡 90% 的典型原因）；优先换 SSD 或迁移数据目录",
                    value: result.Random4kP95Ms, unit: "ms", scope: tag))
            : Outcome.Error("disk.rand4k_p95", "4K 随机写基准未能完成" + note, tag);

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>([seq, rand]);
    }
}
