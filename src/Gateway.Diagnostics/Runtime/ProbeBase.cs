using Gateway.Diagnostics.Abstractions;

namespace Gateway.Diagnostics.Runtime;

public abstract class ProbeBase : IProbe
{
    public abstract string Id { get; }
    public abstract string Category { get; }

    public virtual ProbeGroup Group => ProbeGroup.QuickLocal;
    public virtual ProbeContextScope Scope => ProbeContextScope.Both;
    public virtual bool RequiresElevation => false;
    public virtual TimeSpan Timeout => TimeSpan.FromSeconds(10);

    public abstract Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct);

    protected static string Tag(IProbeContext ctx) =>
        ctx.Scope == ProbeContextScope.ServiceOnly ? "service" : "user";

    protected static IReadOnlyList<ProbeOutcome> One(ProbeOutcome outcome) => [outcome];
}
