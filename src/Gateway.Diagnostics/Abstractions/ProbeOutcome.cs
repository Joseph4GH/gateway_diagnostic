using System.Text.Json.Serialization;

namespace Gateway.Diagnostics.Abstractions;

/// <summary>一条检查结论。一个探针可产出多条（端口矩阵、权限矩阵）。</summary>
public sealed class ProbeOutcome
{
    public required string ProbeId { get; init; }
    public string? Title { get; init; }
    public string? Category { get; init; }
    public ProbeStatus Status { get; init; }

    /// <summary>数值结果（阈值判定用）。</summary>
    public double? Value { get; init; }
    public string? Unit { get; init; }

    /// <summary>枚举结果，供 rules.json 的 map 规则匹配，如 "network" / "local_fixed"。</summary>
    public string? Key { get; init; }

    /// <summary>证据：实际发生了什么，必须基于实测而不是猜测。</summary>
    public string? Evidence { get; init; }

    /// <summary>修复建议（Fail/Warn 必填）。</summary>
    public string? Advice { get; init; }

    /// <summary>可直接复制的修复命令（icacls / netsh / urlacl）。</summary>
    public string? FixCommand { get; init; }

    public bool IsBlocker { get; init; }

    /// <summary>该条来自哪个上下文：user / service。</summary>
    public string? Scope { get; init; }

    /// <summary>探针附带的原始数据（仅用于报告与排障，不参与判定）。</summary>
    public Dictionary<string, object?> Raw { get; init; } = new();

    [JsonIgnore]
    public bool CountsInScore => Status is ProbeStatus.Pass or ProbeStatus.Warn or ProbeStatus.Fail;

    internal ProbeOutcome With(Action<MutableOutcome> mutate)
    {
        var m = new MutableOutcome(this);
        mutate(m);
        return m.ToOutcome();
    }

    public ProbeOutcome AsBlocker(bool blocker = true) => new()
    {
        ProbeId = ProbeId,
        Title = Title,
        Category = Category,
        Status = Status,
        Value = Value,
        Unit = Unit,
        Key = Key,
        Evidence = Evidence,
        Advice = Advice,
        FixCommand = FixCommand,
        IsBlocker = blocker,
        Scope = Scope,
        Raw = Raw
    };

    /// <summary>可变副本，用于规则引擎在不重写全部字段的情况下打补丁。</summary>
    internal sealed class MutableOutcome
    {
        private readonly ProbeOutcome _source;
        public MutableOutcome(ProbeOutcome source) => _source = source;

        public ProbeStatus? Status { get; set; }
        public string? Title { get; set; }
        public string? Category { get; set; }
        public string? Scope { get; set; }
        public string? Evidence { get; set; }
        public string? Advice { get; set; }
        public string? FixCommand { get; set; }
        public bool? IsBlocker { get; set; }

        public ProbeOutcome ToOutcome() => new()
        {
            ProbeId = _source.ProbeId,
            Title = Title ?? _source.Title,
            Category = Category ?? _source.Category,
            Status = Status ?? _source.Status,
            Value = _source.Value,
            Unit = _source.Unit,
            Key = _source.Key,
            Evidence = Evidence ?? _source.Evidence,
            Advice = Advice ?? _source.Advice,
            FixCommand = FixCommand ?? _source.FixCommand,
            IsBlocker = IsBlocker ?? _source.IsBlocker,
            Scope = Scope ?? _source.Scope,
            Raw = _source.Raw
        };
    }
}

/// <summary>探针产出工厂，减少调用点样板代码。</summary>
public static class Outcome
{
    public static ProbeOutcome Pass(string id, string? evidence = null, double? value = null,
        string? unit = null, string? key = null, string? scope = null) => new()
    {
        ProbeId = id,
        Status = ProbeStatus.Pass,
        Evidence = evidence,
        Value = value,
        Unit = unit,
        Key = key,
        Scope = scope
    };

    public static ProbeOutcome Warn(string id, string? evidence = null, string? advice = null,
        string? fix = null, double? value = null, string? unit = null, string? key = null,
        string? scope = null) => new()
    {
        ProbeId = id,
        Status = ProbeStatus.Warn,
        Evidence = evidence,
        Advice = advice,
        FixCommand = fix,
        Value = value,
        Unit = unit,
        Key = key,
        Scope = scope
    };

    public static ProbeOutcome Fail(string id, string? evidence = null, string? advice = null,
        string? fix = null, bool blocker = false, double? value = null, string? unit = null,
        string? key = null, string? scope = null) => new()
    {
        ProbeId = id,
        Status = ProbeStatus.Fail,
        Evidence = evidence,
        Advice = advice,
        FixCommand = fix,
        IsBlocker = blocker,
        Value = value,
        Unit = unit,
        Key = key,
        Scope = scope
    };

    public static ProbeOutcome Skip(string id, string? evidence = null, string? scope = null) => new()
    {
        ProbeId = id,
        Status = ProbeStatus.Skipped,
        Evidence = evidence,
        Scope = scope
    };

    public static ProbeOutcome Error(string id, string? evidence = null, string? scope = null) => new()
    {
        ProbeId = id,
        Status = ProbeStatus.Error,
        Evidence = evidence,
        Scope = scope
    };
}
