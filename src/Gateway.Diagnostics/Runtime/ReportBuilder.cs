using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Gateway.Diagnostics.Reporting;

namespace Gateway.Diagnostics.Runtime;

/// <summary>把探针结论汇总成报告：分类得分 + 结论等级 + 双上下文合并。</summary>
public sealed class ReportBuilder
{
    private readonly RuleSet _rules;

    public ReportBuilder(RuleSet rules) => _rules = rules;

    public AssessmentReport Build(HostCheckOptions options, IProbeContext ctx, ProbeRunResult run,
        IReadOnlyList<ProbeOutcome>? extra = null)
    {
        var all = run.Outcomes.Concat(extra ?? []).ToList();
        var (major, minor, build, osName) = HostIdentity.OsVersion();

        var report = new AssessmentReport
        {
            RulesVersion = _rules.Version,
            GeneratedAt = DateTimeOffset.Now,
            Mode = options.Mode == CheckMode.Deep ? "deep" : "quick",
            ElapsedMs = run.ElapsedMs,
            Context = new ContextInfo
            {
                Scope = ctx.Scope == ProbeContextScope.ServiceOnly ? "service_session" : "user_session",
                Identity = ctx.Identity,
                Elevated = ctx.IsElevated,
                SessionId = ctx.SessionId,
                Machine = Environment.MachineName,
                Os = $"{osName} {major}.{minor}.{build}",
                Fingerprint = MachineFingerprint.Compute(),
                ToolVersion = typeof(ReportBuilder).Assembly.GetName().Version?.ToString() ?? "1.0.0"
            },
            Warnings = run.Warnings.ToList()
        };

        foreach (var outcome in all)
        {
            var normalized = NormalizeCategory(outcome);
            report.Outcomes.Add(normalized);
        }

        BuildCategories(report);
        BuildVerdict(report);

        if (ctx.Bag.TryGetValue("network.section", out var section) && section is NetworkSection net)
        {
            report.Network = net;
        }

        report.Permissions = report.Outcomes
            .Where(o => string.Equals(o.Category, "permission", StringComparison.OrdinalIgnoreCase))
            .Select(o => new PermissionSection
            {
                Capability = o.ProbeId,
                Status = o.Status.ToWire(),
                Error = o.Evidence,
                AclSummary = o.Raw.TryGetValue("acl", out var acl) ? acl?.ToString() : null,
                Fix = o.FixCommand ?? o.Advice,
                Scope = o.Scope
            })
            .ToList();

        return report;
    }

    private ProbeOutcome NormalizeCategory(ProbeOutcome outcome)
    {
        if (!string.IsNullOrEmpty(outcome.Category)) return outcome;
        return _rules.ItemCategory.TryGetValue(outcome.ProbeId, out var cat)
            ? outcome.With(m => m.Category = cat)
            : outcome;
    }

    private bool IsScored(ProbeOutcome outcome)
    {
        if (!_rules.Items.TryGetValue(outcome.ProbeId, out var item)) return true;
        return !item.Kind.Equals("info", StringComparison.OrdinalIgnoreCase);
    }

    private void BuildCategories(AssessmentReport report)
    {
        foreach (var category in _rules.Categories)
        {
            var outcomes = report.Outcomes
                .Where(o => string.Equals(o.Category, category.Id, StringComparison.OrdinalIgnoreCase))
                .Where(IsScored)
                .ToList();

            var evaluated = outcomes.Where(o => o.CountsInScore).ToList();
            var pass = evaluated.Count(o => o.Status == ProbeStatus.Pass);
            var warn = evaluated.Count(o => o.Status == ProbeStatus.Warn);
            var fail = evaluated.Count(o => o.Status == ProbeStatus.Fail);

            var score = evaluated.Count == 0
                ? 0
                : (pass + warn * 0.5) / evaluated.Count * 100.0;

            report.Categories.Add(new CategoryResult
            {
                Id = category.Id,
                Name = category.Name,
                Weight = category.Weight,
                Score = Math.Round(score, 1),
                Pass = pass,
                Warn = warn,
                Fail = fail,
                Skipped = outcomes.Count(o => o.Status is ProbeStatus.Skipped or ProbeStatus.Unsupported),
                Error = outcomes.Count(o => o.Status == ProbeStatus.Error),
                Evaluated = evaluated.Count > 0,
                Outcomes = outcomes
            });
        }
    }

    private void BuildVerdict(AssessmentReport report)
    {
        var blockers = report.Outcomes
            .Where(o => o.IsBlocker && o.Status == ProbeStatus.Fail)
            // 权限类阻塞置顶：磁盘慢是「会慢」，权限错是「直接不工作」
            .OrderByDescending(o => string.Equals(o.Category, "permission", StringComparison.OrdinalIgnoreCase))
            .ThenBy(o => o.ProbeId, StringComparer.Ordinal)
            .ToList();

        var evaluated = report.Categories.Where(c => c.Evaluated).ToList();
        var weightSum = evaluated.Sum(c => c.Weight);
        var total = weightSum <= 0 ? 0 : evaluated.Sum(c => c.Weight * c.Score) / weightSum;
        total = Math.Round(total, 1);

        string level;
        string levelText;
        if (blockers.Count > 0)
        {
            level = "not_ready";
            levelText = "不满足运行要求";
        }
        else if (total >= _rules.Verdict.Recommend)
        {
            level = "ready";
            levelText = "推荐安装";
        }
        else if (total >= _rules.Verdict.Caution)
        {
            level = "risk";
            levelText = "可以安装，有风险";
        }
        else
        {
            level = "not_recommended";
            levelText = "不建议安装";
        }

        var summary = blockers.Count > 0
            ? $"{blockers.Count} 项硬性限制：{string.Join(" · ", blockers.Select(b => b.Title ?? b.ProbeId))}"
            : evaluated.Count == 0
                ? "本次没有任何可评分的检查项"
                : "无阻塞项";

        report.Verdict = new Verdict
        {
            Level = level,
            LevelText = levelText,
            Score = total,
            Summary = summary,
            Blockers = blockers.Select(b => new BlockerRef
            {
                Id = b.ProbeId,
                Title = b.Title ?? b.ProbeId,
                Evidence = b.Evidence,
                Scope = b.Scope
            }).ToList()
        };
    }

    /// <summary>把服务侧 selfcheck 合并进报告（双视角）。</summary>
    public static void MergeServiceContext(AssessmentReport report, AssessmentReport? serviceReport, string source,
        TimeSpan maxAge)
    {
        if (serviceReport is null)
        {
            report.ServiceContext = new ServiceContextInfo { Available = false, Source = source };
            return;
        }

        var age = DateTimeOffset.Now - serviceReport.GeneratedAt;
        if (age > maxAge || age < TimeSpan.FromMinutes(-5))
        {
            report.ServiceContext = new ServiceContextInfo
            {
                Available = false,
                CollectedAt = serviceReport.GeneratedAt,
                Identity = serviceReport.Context.Identity,
                SessionId = serviceReport.Context.SessionId,
                Source = $"{source}（已过期 {(int)age.TotalMinutes} 分钟，>{(int)maxAge.TotalMinutes} 分钟不采信）",
                AgeMinutes = (int)age.TotalMinutes
            };
            return;
        }

        report.ServiceContext = new ServiceContextInfo
        {
            Available = true,
            CollectedAt = serviceReport.GeneratedAt,
            Identity = serviceReport.Context.Identity,
            SessionId = serviceReport.Context.SessionId,
            Source = source,
            AgeMinutes = (int)age.TotalMinutes
        };

        report.ServiceOutcomes = serviceReport.Outcomes
            .GroupBy(o => o.ProbeId)
            .ToDictionary(g => g.Key, g => g.Last(), StringComparer.OrdinalIgnoreCase);
    }
}
