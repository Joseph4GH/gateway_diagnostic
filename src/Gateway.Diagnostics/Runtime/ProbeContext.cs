using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;

namespace Gateway.Diagnostics.Runtime;

public sealed class ProbeContext : IProbeContext
{
    public ProbeContext(HostCheckOptions options, ProbeContextScope scope)
    {
        Options = options;
        Scope = scope;
        StartedAt = DateTimeOffset.Now;
    }

    public HostCheckOptions Options { get; }
    public ProbeContextScope Scope { get; }
    public bool IsElevated => HostIdentity.IsElevated;
    public string Identity => HostIdentity.Identity;
    public int SessionId => HostIdentity.SessionId;
    public DateTimeOffset StartedAt { get; }
    public IDictionary<string, object?> Bag { get; } = new Dictionary<string, object?>();

    /// <summary>上下文标签（写入每条结论，供双视角展示）。</summary>
    public string ScopeTag => Scope == ProbeContextScope.ServiceOnly ? "service" : "user";
}
