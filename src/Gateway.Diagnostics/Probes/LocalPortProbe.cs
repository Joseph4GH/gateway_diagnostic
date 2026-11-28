using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Gateway.Diagnostics.Interop;

namespace Gateway.Diagnostics.Probes;

/// <summary>
/// 本地端口三层含义中的后两层：
/// 1) 管理端口是否被别的程序占了（HttpListener 起不来最常见的原因）
/// 2) 当前身份能不能绑该端口（http://+:port/ 需要 urlacl，否则 AccessDenied —— 权限与网络的交叉坑）
/// 远程可达性由 NetworkProbe 的端口矩阵负责。
/// </summary>
public sealed class LocalPortProbe : ProbeBase
{
    public override string Id => "probe.local_port";
    public override string Category => "network";
    public override ProbeGroup Group => ProbeGroup.QuickLocal;
    public override TimeSpan Timeout => TimeSpan.FromSeconds(10);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var port = ctx.Options.LocalHttpPort;
        if (port <= 0)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
                [Outcome.Skip("net.local_port", "未启用本地管理接口（--http-port），不检测本地端口", tag)]);
        }

        var occupiedBy = FindListener(port);
        if (occupiedBy is not null)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Warn("net.local_port",
                    $"本地端口 {port} 已被占用：{occupiedBy}（网关本地接口会起不来）",
                    advice: "换一个管理端口，或停掉占用该端口的程序",
                    fix: $"netstat -ano | findstr :{port}", key: "occupied", scope: tag)
            ]);
        }

        // 真实绑定测试：HttpListener 用强通配符前缀，非管理员/无 urlacl 必然 AccessDenied
        try
        {
            using var listener = new HttpListener();
            listener.Prefixes.Add($"http://+:{port}/");
            listener.Start();
            listener.Stop();
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
                [Outcome.Pass("net.local_port", $"本地端口 {port} 未被占用，且当前身份可直接绑定 http://+:{port}/",
                    key: "free", scope: tag)]);
        }
        catch (HttpListenerException ex) when (ex.ErrorCode == 5)
        {
            var bindOk = TryBindTcp(port);
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                bindOk
                    ? Outcome.Warn("net.local_port",
                        $"本地端口 {port} 可用 TCP 绑定，但 HttpListener 强通配符绑定被拒绝（需 urlacl）",
                        advice: $"给该前缀授权，或改用 http://localhost:{port}/ 并只监听回环",
                        fix: $@"netsh http add urlacl url=http://+:{port}/ user=""NT AUTHORITY\SYSTEM""",
                        key: "bind_denied", scope: tag)
                    : Outcome.Warn("net.local_port", $"本地端口 {port} 绑定失败：{ex.Message}",
                        advice: "端口被保留或被安全软件拦截，换端口复测", key: "bind_denied", scope: tag)
            ]);
        }
        catch (Exception ex)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Warn("net.local_port", $"本地端口 {port} 绑定测试异常：{ex.GetType().Name}: {ex.Message}",
                    advice: "换端口或检查安全软件", key: "bind_denied", scope: tag)
            ]);
        }
    }

    private static bool TryBindTcp(int port)
    {
        try
        {
            var listener = new TcpListener(IPAddress.Any, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string? FindListener(int port)
    {
        try
        {
            var active = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
            if (!active.Any(endpoint => endpoint.Port == port)) return null;

            // 用 netstat -ano 补进程名，报告里直接告诉用户「被谁占了」
            var result = ProcessRunner.Run("netstat.exe", ["-ano", "-p", "tcp"], TimeSpan.FromSeconds(8));
            if (!result.Ok) return "未知进程";

            foreach (var line in result.StdOut.Split('\n'))
            {
                var text = line.Trim();
                if (!text.Contains($"LISTENING", StringComparison.OrdinalIgnoreCase)
                    && !text.Contains("侦听", StringComparison.OrdinalIgnoreCase)) continue;

                var parts = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 5) continue;
                var local = parts[1];
                var colon = local.LastIndexOf(':');
                if (colon < 0 || !int.TryParse(local[(colon + 1)..], out var localPort) || localPort != port) continue;
                if (!int.TryParse(parts[^1], out var pid)) continue;

                try
                {
                    using var process = Process.GetProcessById(pid);
                    return $"{process.ProcessName} (PID {pid})";
                }
                catch
                {
                    return $"PID {pid}";
                }
            }

            return "未知进程";
        }
        catch
        {
            return null;
        }
    }
}
