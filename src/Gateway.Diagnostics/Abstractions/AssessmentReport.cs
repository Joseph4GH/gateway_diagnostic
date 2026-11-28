using System.Text.Json.Serialization;

namespace Gateway.Diagnostics.Abstractions;

public sealed class AssessmentReport
{
    public int SchemaVersion { get; set; } = 1;
    public string RulesVersion { get; set; } = "unknown";
    public DateTimeOffset GeneratedAt { get; set; }
    public string Mode { get; set; } = "quick";
    public long ElapsedMs { get; set; }
    public ContextInfo Context { get; set; } = new();
    public ServiceContextInfo? ServiceContext { get; set; }
    public Verdict Verdict { get; set; } = new();
    public List<CategoryResult> Categories { get; set; } = [];
    public List<ProbeOutcome> Outcomes { get; set; } = [];
    public NetworkSection Network { get; set; } = new();
    public List<PermissionSection> Permissions { get; set; } = [];

    /// <summary>体检自身的问题（探针异常、缺失规则），不是被检对象的问题。</summary>
    public List<string> Warnings { get; set; } = [];

    /// <summary>服务视角并排结果（ProbeId → Outcome），仅内存使用，不直接序列化。</summary>
    [JsonIgnore]
    public Dictionary<string, ProbeOutcome> ServiceOutcomes { get; set; } = new();

    [JsonIgnore]
    public Dictionary<string, ProbeOutcome> OutcomeIndex =>
        Outcomes.GroupBy(o => o.ProbeId).ToDictionary(g => g.Key, g => g.Last());
}

public sealed class ContextInfo
{
    public string Scope { get; set; } = "user_session";
    public string Identity { get; set; } = "";
    public bool Elevated { get; set; }
    public int SessionId { get; set; }
    public string Machine { get; set; } = Environment.MachineName;
    public string Os { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string ToolVersion { get; set; } = "";
}

public sealed class ServiceContextInfo
{
    public bool Available { get; set; }
    public DateTimeOffset? CollectedAt { get; set; }
    public string Identity { get; set; } = "";
    public int SessionId { get; set; }
    public string Source { get; set; } = "";
    public int AgeMinutes { get; set; }
}

public sealed class Verdict
{
    /// <summary>ready / risk / not_recommended / not_ready</summary>
    public string Level { get; set; } = "ready";
    public string LevelText { get; set; } = "";
    public double Score { get; set; }
    public List<BlockerRef> Blockers { get; set; } = [];
    public string Summary { get; set; } = "";
}

public sealed class BlockerRef
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string? Evidence { get; set; }
    public string? Scope { get; set; }
}

public sealed class CategoryResult
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public int Weight { get; set; }
    public double Score { get; set; }
    public int Pass { get; set; }
    public int Warn { get; set; }
    public int Fail { get; set; }
    public int Skipped { get; set; }
    public int Error { get; set; }
    public bool Evaluated { get; set; }
    public List<ProbeOutcome> Outcomes { get; set; } = [];
}

public sealed class NetworkSection
{
    public List<ChainStage> DiagnosticChain { get; set; } = [];
    public List<PortRow> PortMatrix { get; set; } = [];
    public FirewallInfo? Firewall { get; set; }
    public double? DnsMs { get; set; }
    public double? RttP95Ms { get; set; }
    public double? PacketLossPercent { get; set; }
    public double? ClockSkewSeconds { get; set; }
    public string? ChainConclusion { get; set; }
}

public sealed class ChainStage
{
    public string Stage { get; set; } = "";
    public string Status { get; set; } = "skipped";
    public long? Ms { get; set; }
    public string? Error { get; set; }
    public string? Note { get; set; }
}

public sealed class PortRow
{
    public int Port { get; set; }
    public string Purpose { get; set; } = "";
    public bool Reachable { get; set; }
    public long? Ms { get; set; }
    public string? Error { get; set; }
    public string? Note { get; set; }
}

public sealed class FirewallInfo
{
    public bool? Domain { get; set; }
    public bool? Private { get; set; }
    public bool? Public { get; set; }
    public string OutboundDefault { get; set; } = "unknown";
    public bool? AppBlockRulePresent { get; set; }
    public bool? AppAllowRulePresent { get; set; }
    public List<FirewallRuleRef> AppRules { get; set; } = [];
    public string Source { get; set; } = "com";
    public string? ThirdPartySecurity { get; set; }
}

public sealed class FirewallRuleRef
{
    public string Action { get; set; } = "";
    public string Name { get; set; } = "";
    public string Direction { get; set; } = "";
    public string? Protocol { get; set; }
    public string? LocalPorts { get; set; }
}

public sealed class PermissionSection
{
    public string Capability { get; set; } = "";
    public string Status { get; set; } = "";
    public string? Error { get; set; }
    public string? AclSummary { get; set; }
    public string? Fix { get; set; }
    public string? Scope { get; set; }
}
