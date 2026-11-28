namespace Gateway.Diagnostics.Abstractions;

/// <summary>单条检查结论的状态。</summary>
public enum ProbeStatus
{
    Pass,
    Warn,
    Fail,
    Skipped,
    Unsupported,
    Error
}

/// <summary>探针适用的运行上下文。服务侧只跑 Both / ServiceOnly 的轻量项。</summary>
public enum ProbeContextScope
{
    /// <summary>两个上下文都跑（默认）。</summary>
    Both,

    /// <summary>只在交互式用户会话跑（UI 相关、重量级基准）。</summary>
    UserSession,

    /// <summary>只在服务会话跑（避免与业务 IO 争抢的压力测试除外）。</summary>
    ServiceOnly
}

/// <summary>编排分组：同组并行，组间串行，避免 CPU/IO/网络互相污染。</summary>
public enum ProbeGroup
{
    QuickLocal,
    NetworkSensitive,
    DiskHeavy,
    CpuIntensive
}

/// <summary>体检模式。深度模式延长基准时长与超时预算。</summary>
public enum CheckMode
{
    Quick,
    Deep
}

public static class ProbeStatusExtensions
{
    /// <summary>报告里的稳定枚举值（不要用 ToString()，避免本地化/改名破坏上报数据）。</summary>
    public static string ToWire(this ProbeStatus status) => status switch
    {
        ProbeStatus.Pass => "pass",
        ProbeStatus.Warn => "warn",
        ProbeStatus.Fail => "fail",
        ProbeStatus.Skipped => "skipped",
        ProbeStatus.Unsupported => "unsupported",
        _ => "error"
    };

    public static bool IsFailure(this ProbeStatus status) =>
        status is ProbeStatus.Fail or ProbeStatus.Warn;
}
