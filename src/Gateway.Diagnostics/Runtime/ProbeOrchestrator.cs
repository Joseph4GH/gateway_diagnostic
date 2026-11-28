using System.Diagnostics;
using Gateway.Diagnostics.Abstractions;

namespace Gateway.Diagnostics.Runtime;

public sealed record ProbeRunResult(
    IReadOnlyList<ProbeOutcome> Outcomes,
    IReadOnlyList<string> Warnings,
    long ElapsedMs);

/// <summary>
/// 分组并行 + 每探针独立超时 + 异常隔离。
/// 关键约束：任何单探针异常/超时都不能影响整体出报告，只能让该项显示「未检测」。
/// </summary>
public sealed class ProbeOrchestrator
{
    private static readonly ProbeGroup[] GroupOrder =
    [
        ProbeGroup.CpuIntensive,
        ProbeGroup.DiskHeavy,
        ProbeGroup.NetworkSensitive,
        ProbeGroup.QuickLocal
    ];

    public async Task<ProbeRunResult> RunAsync(IReadOnlyList<IProbe> probes, ProbeContext ctx,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var outcomes = new List<ProbeOutcome>();
        var warnings = new List<string>();

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(ctx.Options.TotalBudgetSeconds));

        foreach (var group in GroupOrder)
        {
            var groupProbes = probes.Where(p => p.Group == group).ToArray();
            if (groupProbes.Length == 0) continue;

            if (budget.IsCancellationRequested)
            {
                outcomes.AddRange(groupProbes.Select(p => Outcome.Skip(p.Id,
                    $"总预算 {ctx.Options.TotalBudgetSeconds}s 已用尽，该项未执行", Tag(ctx))));
                warnings.Add($"总预算 {ctx.Options.TotalBudgetSeconds}s 用尽，{group} 组 {groupProbes.Length} 项未执行");
                continue;
            }

            var tasks = groupProbes.Select(p => RunOneSafeAsync(p, ctx, budget.Token)).ToArray();
            var groupResults = await Task.WhenAll(tasks).ConfigureAwait(false);

            foreach (var (probe, probeOutcomes, warning) in groupResults)
            {
                outcomes.AddRange(probeOutcomes);
                if (warning is not null) warnings.Add(warning);
            }
        }

        sw.Stop();
        return new ProbeRunResult(outcomes, warnings, sw.ElapsedMilliseconds);
    }

    private static async Task<(IProbe probe, IReadOnlyList<ProbeOutcome> outcomes, string? warning)>
        RunOneSafeAsync(IProbe probe, ProbeContext ctx, CancellationToken budgetToken)
    {
        if (probe.Scope != ProbeContextScope.Both && probe.Scope != ctx.Scope)
        {
            return (probe, [Outcome.Skip(probe.Id, "该上下文不适用", Tag(ctx))], null);
        }

        if (probe.RequiresElevation && !ctx.IsElevated)
        {
            return (probe, [Outcome.Skip(probe.Id, "需要管理员权限（可选检测，未提权故跳过；此项不计入评分）",
                Tag(ctx))], null);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(budgetToken);
        timeout.CancelAfter(probe.Timeout);
        var sw = Stopwatch.StartNew();

        try
        {
            var result = await probe.RunAsync(ctx, timeout.Token).ConfigureAwait(false);
            sw.Stop();
            var scoped = result.Select(o => o.Scope is null ? o.With(m => m.Scope = Tag(ctx)) : o).ToArray();
            return (probe, scoped, null);
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            var timedOut = !budgetToken.IsCancellationRequested;
            var evidence = timedOut
                ? $"超时（{probe.Timeout.TotalSeconds:0.#}s）未返回，该项按未检测处理"
                : "总预算用尽，该项未执行";
            return (probe, [Outcome.Error(probe.Id, evidence, Tag(ctx))],
                timedOut ? $"{probe.Id} 超时（>{probe.Timeout.TotalSeconds:0.#}s）" : null);
        }
        catch (Exception ex)
        {
            sw.Stop();
            // 异常隔离：只影响此项，且不计入评分分母（Error）
            return (probe, [Outcome.Error(probe.Id, $"{ex.GetType().Name}: {ex.Message}", Tag(ctx))],
                $"{probe.Id} 异常：{ex.GetType().Name}");
        }
    }

    private static string Tag(ProbeContext ctx) => ctx.ScopeTag;
}
