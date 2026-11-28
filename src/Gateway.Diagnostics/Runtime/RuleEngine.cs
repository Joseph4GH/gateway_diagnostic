using Gateway.Diagnostics.Abstractions;

namespace Gateway.Diagnostics.Runtime;

/// <summary>把探针的实测值/枚举套上 rules.json 的阈值，得到最终状态、建议与阻塞标记。</summary>
public sealed class RuleEngine
{
    private readonly RuleSet _rules;

    public RuleEngine(RuleSet rules) => _rules = rules;

    public RuleSet Rules => _rules;

    public ProbeOutcome Apply(ProbeOutcome outcome)
    {
        if (!_rules.Items.TryGetValue(outcome.ProbeId, out var item))
        {
            // 没有对应规则：完全尊重探针自己的判定（例如未纳入规则的诊断项）
            return outcome;
        }

        var status = outcome.Status;
        var blocker = outcome.IsBlocker;

        if (item.Kind.Equals("threshold", StringComparison.OrdinalIgnoreCase) && outcome.Value.HasValue)
        {
            status = EvaluateThreshold(item, outcome.Value.Value);
        }
        else if (item.Kind.Equals("map", StringComparison.OrdinalIgnoreCase)
                 && !string.IsNullOrEmpty(outcome.Key)
                 && item.Map is { Count: > 0 })
        {
            if (item.Map.TryGetValue(outcome.Key, out var mapped))
            {
                status = ParseStatus(mapped) ?? status;
            }
        }

        // 数值型阻塞线（与状态无关，例如剩余空间 < 2GB 直接阻塞）
        if (outcome.Value.HasValue)
        {
            var raw = item.Direction.Equals("absolute", StringComparison.OrdinalIgnoreCase)
                ? Math.Abs(outcome.Value.Value)
                : outcome.Value.Value;
            if (item.BlockerBelow.HasValue && raw < item.BlockerBelow.Value) blocker = true;
            if (item.BlockerAbove.HasValue && raw > item.BlockerAbove.Value) blocker = true;
        }

        if (!string.IsNullOrEmpty(outcome.Key) && item.BlockerKeys is { Count: > 0 }
            && item.BlockerKeys.Contains(outcome.Key, StringComparer.OrdinalIgnoreCase))
        {
            blocker = true;
        }

        if (item.Blocker && status == ProbeStatus.Fail) blocker = true;

        var evidence = outcome.Evidence;
        if (string.IsNullOrWhiteSpace(evidence))
        {
            evidence = status == ProbeStatus.Pass ? item.PassText : item.FailText;
        }

        return outcome.With(m =>
        {
            m.Status = status;
            m.Title = item.Title;
            m.Evidence = evidence;
            m.Advice = outcome.Advice ?? item.Advice;
            m.FixCommand = outcome.FixCommand ?? item.Fix;
            m.IsBlocker = blocker;
            if (string.IsNullOrEmpty(outcome.Category)
                && _rules.ItemCategory.TryGetValue(item.Id, out var categoryId))
            {
                m.Category = categoryId;
            }
        });
    }

    /// <summary>为规则里存在、但本次上下文没有采集的项补 Skipped，保证「未检测」可见而不是静默消失。</summary>
    public IReadOnlyList<ProbeOutcome> FillMissing(IReadOnlyCollection<ProbeOutcome> outcomes, string reason)
    {
        var present = outcomes.Select(o => o.ProbeId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var filled = new List<ProbeOutcome>();
        foreach (var item in _rules.Items.Values)
        {
            if (present.Contains(item.Id)) continue;
            if (item.Kind.Equals("info", StringComparison.OrdinalIgnoreCase)) continue;
            filled.Add(new ProbeOutcome
            {
                ProbeId = item.Id,
                Title = item.Title,
                Category = _rules.ItemCategory.TryGetValue(item.Id, out var cat) ? cat : null,
                Status = ProbeStatus.Skipped,
                Evidence = reason,
                Unit = item.Unit
            });
        }

        return filled;
    }

    private static ProbeStatus EvaluateThreshold(RuleItem item, double value)
    {
        var isLower = item.Direction.Equals("lower", StringComparison.OrdinalIgnoreCase);
        var isAbsolute = item.Direction.Equals("absolute", StringComparison.OrdinalIgnoreCase);
        var v = isAbsolute ? Math.Abs(value) : value;
        var pass = item.Pass ?? double.NaN;
        var warn = item.Warn ?? pass;

        // absolute = 绝对值越小越好（如时钟偏差），与 lower 同向
        if (isLower || isAbsolute)
        {
            if (double.IsNaN(pass)) return ProbeStatus.Pass;
            if (v <= pass) return ProbeStatus.Pass;
            if (v <= warn) return ProbeStatus.Warn;
            return ProbeStatus.Fail;
        }

        if (double.IsNaN(pass)) return ProbeStatus.Pass;
        if (v >= pass) return ProbeStatus.Pass;
        if (v >= warn) return ProbeStatus.Warn;
        return ProbeStatus.Fail;
    }

    private static ProbeStatus? ParseStatus(string? text) => (text ?? "").ToLowerInvariant() switch
    {
        "pass" => ProbeStatus.Pass,
        "warn" => ProbeStatus.Warn,
        "fail" => ProbeStatus.Fail,
        "skipped" => ProbeStatus.Skipped,
        "unsupported" => ProbeStatus.Unsupported,
        "error" => ProbeStatus.Error,
        _ => null
    };
}
