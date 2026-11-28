using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Reporting;
using Gateway.Diagnostics.Runtime;

namespace Gateway.Diagnostics.Cli;

/// <summary>自测：规则加载、阈值/枚举判定、阻塞项、跳过项不计分、双上下文合并。</summary>
internal static class SelfTest
{
    private static int _failed;

    public static int Run(RuleSet rules)
    {
        Console.WriteLine();
        Console.WriteLine("▶ 自测：规则引擎与报告汇总");
        Console.WriteLine();

        Check("rules.json 可加载", rules.Categories.Count >= 7, $"维度 {rules.Categories.Count} 个");
        Check("规则条目完整", rules.Items.Count >= 40, $"条目 {rules.Items.Count} 个");
        Check("权重合计 100", Math.Abs(rules.TotalWeight - 100) < 0.001, $"实际 {rules.TotalWeight}");
        Check("规则带版本号", !string.IsNullOrWhiteSpace(rules.Version) && rules.Version != "unknown", rules.Version);
        Check("机器指纹稳定", MachineFingerprint.Compute().Length == 16, MachineFingerprint.Compute());

        var engine = new RuleEngine(rules);

        // 1) 阈值：剩余空间 1GB → Fail + 阻塞（blockerBelow=2）
        var freeSpace = engine.Apply(Outcome.Pass("disk.free_space", "test", value: 1, unit: "GB"));
        Check("阈值判定：空间 1GB 判失败并阻塞",
            freeSpace.Status == ProbeStatus.Fail && freeSpace.IsBlocker,
            $"{freeSpace.Status} blocker={freeSpace.IsBlocker}");

        // 2) 阈值：剩余空间 50GB → Pass
        var plenty = engine.Apply(Outcome.Pass("disk.free_space", "test", value: 50));
        Check("阈值判定：空间 50GB 通过", plenty.Status == ProbeStatus.Pass, plenty.Status.ToString());

        // 3) 枚举：映射盘 → Fail + 阻塞
        var mapped = engine.Apply(Outcome.Pass("perm.data_dir_scope", "test", key: "mapped"));
        Check("枚举判定：映射盘判失败并阻塞",
            mapped.Status == ProbeStatus.Fail && mapped.IsBlocker, $"{mapped.Status} blocker={mapped.IsBlocker}");

        // 4) 时钟偏差 600s → 阻塞
        var clock = engine.Apply(Outcome.Pass("net.clock_skew", "test", value: 600, unit: "s"));
        Check("阈值判定：时钟偏差 600s 阻塞", clock.Status == ProbeStatus.Fail && clock.IsBlocker,
            $"{clock.Status} blocker={clock.IsBlocker}");

        // 5) 全通过 → 推荐安装、100 分
        var allPass = rules.Items.Values
            .Where(i => !i.Kind.Equals("info", StringComparison.OrdinalIgnoreCase))
            .Select(i => new ProbeOutcome { ProbeId = i.Id, Status = ProbeStatus.Pass, Scope = "user" })
            .ToList();

        var goodReport = BuildReport(rules, allPass);
        Check("全通过 → 推荐安装 100 分",
            goodReport.Verdict.Level == "ready" && Math.Abs(goodReport.Verdict.Score - 100) < 0.01,
            $"{goodReport.Verdict.Level} {goodReport.Verdict.Score:0.0}");

        // 6) 未检测项不计入分母：全通过 + Error/Skipped 仍是 100 分
        var withSkips = allPass.ToList();
        withSkips.Add(new ProbeOutcome { ProbeId = "perm.registry_write", Status = ProbeStatus.Error, Scope = "user" });
        withSkips = withSkips.GroupBy(o => o.ProbeId).Select(g => g.Last()).ToList();
        var skipReport = BuildReport(rules, withSkips);
        Check("异常项不计入评分分母", Math.Abs(skipReport.Verdict.Score - 100) < 0.01,
            $"{skipReport.Verdict.Score:0.0}");

        // 7) 单个阻塞项 → not_ready，且阻塞项置顶为权限类
        var blocker = allPass.ToList();
        blocker.Add(Outcome.Fail("perm.data_dir_write", "写入被拒绝", blocker: true));
        var blockedReport = BuildReport(rules, blocker);
        Check("阻塞项 → 不满足运行要求",
            blockedReport.Verdict.Level == "not_ready" && blockedReport.Verdict.Blockers.Count == 1,
            $"{blockedReport.Verdict.Level} blockers={blockedReport.Verdict.Blockers.Count}");

        // 8) FillMissing 补齐未采集项
        var missing = engine.FillMissing(allPass.Take(3).ToList(), "未采集");
        Check("未采集项补 Skipped", missing.Count > 0 && missing.All(o => o.Status == ProbeStatus.Skipped),
            $"补齐 {missing.Count} 项");

        // 9) 双上下文合并
        var serviceReport = BuildReport(rules, [Outcome.Fail("perm.data_dir_write", "服务视角路径不存在",
            blocker: true, scope: "service")], ProbeContextScope.ServiceOnly);
        ReportBuilder.MergeServiceContext(goodReport, serviceReport, "selfcheck.json", TimeSpan.FromMinutes(30));
        Check("双上下文合并",
            goodReport.ServiceContext is { Available: true } && goodReport.ServiceOutcomes.Count == 1,
            $"serviceOutcomes={goodReport.ServiceOutcomes.Count}");

        // 10) 过期自检不采信
        serviceReport.GeneratedAt = DateTimeOffset.Now.AddHours(-2);
        var staleReport = BuildReport(rules, allPass);
        ReportBuilder.MergeServiceContext(staleReport, serviceReport, "selfcheck.json", TimeSpan.FromMinutes(30));
        Check("过期自检不采信", staleReport.ServiceContext is { Available: false }, "已拒绝 2 小时前的自检");

        Console.WriteLine();
        Console.WriteLine(_failed == 0 ? $"✅ 全部自测通过" : $"⛔ {_failed} 项自测失败");
        return _failed == 0 ? 0 : 4;
    }

    private static AssessmentReport BuildReport(RuleSet rules, List<ProbeOutcome> outcomes,
        ProbeContextScope scope = ProbeContextScope.UserSession)
    {
        var options = new HostCheckOptions().Normalize();
        var ctx = new ProbeContext(options, scope);
        var engine = new RuleEngine(rules);
        var applied = outcomes.Select(engine.Apply).ToList();
        var builder = new ReportBuilder(rules);
        return builder.Build(options, ctx, new ProbeRunResult(applied, [], 0));
    }

    private static void Check(string name, bool ok, string detail)
    {
        if (!ok) _failed++;
        Console.WriteLine($"  {(ok ? "✅" : "⛔")} {name}  {(ok ? "" : "→ " + detail)}");
    }
}
