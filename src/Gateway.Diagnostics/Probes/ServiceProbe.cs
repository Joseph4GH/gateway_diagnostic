using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;

namespace Gateway.Diagnostics.Probes;

/// <summary>服务身份与二进制路径：服务账户与当前进程身份不一致时，用户视角测出的结果不能代表服务视角。</summary>
public sealed class ServiceProbe : ProbeBase
{
    public override string Id => "probe.service";
    public override string Category => "os";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(10);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var name = ctx.Options.ServiceName;
        var snapshot = ServiceNative.Query(name);

        if (snapshot is null)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Skip("svc.account", $"服务 {name} 未安装", tag),
                Outcome.Skip("svc.binary", $"服务 {name} 未安装", tag)
            ]);
        }

        var account = snapshot.Account ?? "(未读取到)";
        var isSystem = account.Contains("SYSTEM", StringComparison.OrdinalIgnoreCase);
        var same = string.Equals(account, ctx.Identity, StringComparison.OrdinalIgnoreCase);
        var accountKey = same || isSystem ? "match" : SidsEqual(account, ctx.Identity) ? "match" : "mismatch";

        var accountOutcome = accountKey == "match"
            ? Outcome.Pass("svc.account",
                $"服务账户={account}｜当前进程={ctx.Identity}" +
                (same ? "（一致）" : "（服务以 SYSTEM 运行，权限高于当前用户，用户视角结果不代表服务视角）"),
                key: accountKey, scope: tag)
            : Outcome.Warn("svc.account",
                $"服务账户={account} 与当前进程={ctx.Identity} 不一致",
                advice: "双身份下权限/路径可见性不同，必须同时看「服务视角」结果；服务侧自检需以服务账户运行",
                key: accountKey, scope: tag);

        ProbeOutcome binaryOutcome;
        var binary = ExtractPath(snapshot.BinaryPath);
        if (binary is null)
        {
            binaryOutcome = Outcome.Skip("svc.binary", "无法从服务配置解析可执行文件路径", tag);
        }
        else if (File.Exists(binary))
        {
            binaryOutcome = Outcome.Pass("svc.binary", $"服务映像存在：{binary}", key: "exists", scope: tag);
        }
        else
        {
            binaryOutcome = Outcome.Fail("svc.binary", $"服务映像不存在：{binary}（服务会报 1053/2）",
                advice: "升级/移动安装目录后未更新服务路径；重装服务或修正 binPath",
                fix: $@"sc config {name} binPath= ""{binary}""", blocker: true, key: "missing", scope: tag);
        }

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>([accountOutcome, binaryOutcome]);
    }

    private static bool SidsEqual(string accountA, string accountB)
    {
        try
        {
            var a = new System.Security.Principal.NTAccount(accountA).Translate(typeof(System.Security.Principal.SecurityIdentifier));
            var b = new System.Security.Principal.NTAccount(accountB).Translate(typeof(System.Security.Principal.SecurityIdentifier));
            return a.Equals(b);
        }
        catch
        {
            return false;
        }
    }

    private static string? ExtractPath(string? binaryPath)
    {
        if (string.IsNullOrWhiteSpace(binaryPath)) return null;
        var text = binaryPath.Trim();
        if (text.StartsWith('"'))
        {
            var end = text.IndexOf('"', 1);
            return end > 1 ? text[1..end] : null;
        }

        var exeIndex = text.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return exeIndex > 0 ? text[..(exeIndex + 4)] : text.Split(' ')[0];
    }
}
