namespace Gateway.Diagnostics.Abstractions;

/// <summary>探针契约。实现必须是幂等的、可超时取消的，且自身异常由编排器隔离。</summary>
public interface IProbe
{
    /// <summary>稳定的探针 ID，与 rules.json 的 item id 对应。</summary>
    string Id { get; }

    string Category { get; }

    ProbeGroup Group { get; }

    ProbeContextScope Scope { get; }

    /// <summary>需要管理员才能测；非提权时返回 Skipped，绝不判红。</summary>
    bool RequiresElevation { get; }

    TimeSpan Timeout { get; }

    Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct);
}

/// <summary>探针运行上下文（数据目录、broker、VID/PID、当前身份）。</summary>
public interface IProbeContext
{
    HostCheckOptions Options { get; }

    ProbeContextScope Scope { get; }

    bool IsElevated { get; }

    string Identity { get; }

    int SessionId { get; }

    DateTimeOffset StartedAt { get; }

    /// <summary>探针间共享的中间结果（如网络矩阵结果供报告段复用）。</summary>
    IDictionary<string, object?> Bag { get; }
}
