using System.Diagnostics;
using System.Text.RegularExpressions;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Microsoft.Win32;

namespace Gateway.Diagnostics.Probes;

/// <summary>系统环境：版本、运行库、服务安装态、电源计划、双实例、近 24h 服务启动失败事件。</summary>
public sealed class OsEnvironmentProbe : ProbeBase
{
    public override string Id => "probe.os";
    public override string Category => "os";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(20);

    public override async Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var outcomes = new List<ProbeOutcome>
        {
            CheckVersion(tag),
            CheckRuntimes(tag),
            CheckServiceInstall(ctx, tag),
            CheckPowerPlan(tag),
            CheckDuplicateInstance(ctx, tag)
        };

        outcomes.Add(await CheckServiceFailEventsAsync(tag, ct).ConfigureAwait(false));
        return outcomes;
    }

    private static ProbeOutcome CheckVersion(string tag)
    {
        var (major, minor, build, name) = HostIdentity.OsVersion();
        var supported = major >= 10 && build >= 17763;
        var evidence = $"{name} {major}.{minor}.{build}";

        if (supported) return Outcome.Pass("os.version", evidence, key: "supported", scope: tag);

        return Outcome.Fail("os.version", evidence + "（低于 Windows 10 1809）",
            advice: "网关依赖的新 TLS 栈与 .NET 运行时在 Win7/Win8/早期 Win10 上不可用，必须升级系统",
            blocker: true, key: "unsupported", scope: tag);
    }

    private static ProbeOutcome CheckRuntimes(string tag)
    {
        var details = new List<string>();
        var missing = new List<string>();

        // .NET Framework 4.8+（Release >= 528040）
        var release = ProbeUtil.ReadRegistryInt(RegistryHive.LocalMachine, RegistryView.Registry64,
            @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Release");
        if (release is >= 528040) details.Add($"NETFX {release}");
        else if (release.HasValue) { details.Add($"NETFX {release}（<4.8）"); missing.Add(".NET Framework 4.8"); }
        else { details.Add("NETFX 缺失"); missing.Add(".NET Framework 4.8"); }

        // VC++ 2015-2022 x64/x86
        var vcX64 = ProbeUtil.ReadRegistryInt(RegistryHive.LocalMachine, RegistryView.Registry64,
            @"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64", "Installed") == 1;
        var vcX86 = ProbeUtil.ReadRegistryInt(RegistryHive.LocalMachine, RegistryView.Registry32,
            @"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x86", "Installed") == 1;
        if (vcX64) details.Add("VC++ x64"); else missing.Add("VC++ 2015-2022 x64");
        if (vcX86) details.Add("VC++ x86"); else missing.Add("VC++ x86");

        // .NET 6/8 运行时（若网关为 net8）
        var dotnetRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "shared");
        var desktopRuntimes = SafeList(Path.Combine(dotnetRoot, "Microsoft.WindowsDesktop.App"));
        var coreRuntimes = SafeList(Path.Combine(dotnetRoot, "Microsoft.NETCore.App"));
        if (coreRuntimes.Count > 0) details.Add($"NET {string.Join('/', coreRuntimes)}");
        if (desktopRuntimes.Count > 0) details.Add($"Desktop {string.Join('/', desktopRuntimes)}");

        var evidence = string.Join("｜", details);
        if (missing.Count == 0)
        {
            return Outcome.Pass("os.runtime", "运行库齐全：" + evidence, key: "complete", scope: tag);
        }

        return Outcome.Fail("os.runtime", $"缺少 {string.Join("、", missing)}｜已检测：{evidence}",
            advice: "缺运行库时程序会在启动阶段直接闪退/报 0xc0000135，请安装对应运行库后再部署",
            fix: "安装 .NET Framework 4.8 与 VC++ 2015-2022 Redistributable (x64+x86)",
            blocker: true, key: "missing", scope: tag);
    }

    private static List<string> SafeList(string dir)
    {
        try
        {
            return Directory.Exists(dir)
                ? Directory.GetDirectories(dir).Select(Path.GetFileName).Where(n => n is not null).Cast<string>()
                    .OrderByDescending(n => n, StringComparer.OrdinalIgnoreCase).Take(3).ToList()
                : [];
        }
        catch
        {
            return [];
        }
    }

    private static ProbeOutcome CheckServiceInstall(IProbeContext ctx, string tag)
    {
        var name = ctx.Options.ServiceName;
        var snapshot = ServiceNative.Query(name);
        if (snapshot is null)
        {
            return Outcome.Warn("os.service_install", $"服务 {name} 未安装",
                advice: "安装程序未完成服务注册，网关不会随开机启动；请以管理员身份重新安装",
                key: "not_installed", scope: tag);
        }

        var startType = snapshot.StartType ?? "unknown";
        var evidence = $"服务 {name}：启动类型={startType} 状态={snapshot.State}" +
                       (snapshot.Account is null ? "" : $" 账户={snapshot.Account}");

        return startType switch
        {
            "disabled" => Outcome.Fail("os.service_install", evidence + "（服务被禁用）",
                advice: "服务被策略或手动禁用，开机不会启动；改为自动启动",
                fix: $"sc config {name} start= auto", blocker: true, key: "disabled", scope: tag),
            "not_installed" => Outcome.Warn("os.service_install", evidence, key: "not_installed", scope: tag),
            _ => Outcome.Pass("os.service_install", evidence, key: "installed_auto", scope: tag)
        };
    }

    private static ProbeOutcome CheckPowerPlan(string tag)
    {
        var result = ProcessRunner.Run("powercfg.exe", ["/getactivescheme"], TimeSpan.FromSeconds(10));
        if (!result.Ok || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return Outcome.Skip("os.power_plan", "无法读取电源计划（powercfg 不可用）", tag);
        }

        var text = result.StdOut.Trim();
        var guid = Regex.Match(text, "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
        var id = guid.Success ? guid.Value.ToLowerInvariant() : "";
        var key = id switch
        {
            "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => "high_performance",
            "381b4222-f694-41f0-9685-ff5bb260df2e" => "balanced",
            "a1841308-3541-4fab-bc81-f71556f20b4a" => "power_saver",
            _ => "custom"
        };

        return key switch
        {
            "power_saver" => Outcome.Warn("os.power_plan", text,
                advice: "节能计划会降频并挂起 USB 设备，串口掉线、CPU 降频都可能由此引起；改为平衡或高性能",
                key: key, scope: tag),
            _ => Outcome.Pass("os.power_plan", text, key: key, scope: tag)
        };
    }

    private static ProbeOutcome CheckDuplicateInstance(IProbeContext ctx, string tag)
    {
        var exe = Path.GetFileNameWithoutExtension(ctx.Options.ExecutableName);
        if (string.IsNullOrWhiteSpace(exe)) return Outcome.Skip("os.duplicate_instance", "未配置主程序名", tag);

        try
        {
            var processes = Process.GetProcessesByName(exe)
                .Where(p => p.Id != Environment.ProcessId)
                .ToArray();

            if (processes.Length == 0)
            {
                return Outcome.Pass("os.duplicate_instance", $"未发现其他 {ctx.Options.ExecutableName} 实例", key: "none", scope: tag);
            }

            var detail = string.Join("; ", processes.Select(p => $"{p.ProcessName} (PID {p.Id})"));
            foreach (var p in processes) p.Dispose();

            return Outcome.Fail("os.duplicate_instance", $"检测到已有网关实例在运行：{detail}",
                advice: "双实例会争抢串口与 DB 文件，导致设备掉线、数据错乱；请先退出多余实例",
                blocker: true, key: "running", scope: tag);
        }
        catch (Exception ex)
        {
            return Outcome.Skip("os.duplicate_instance", $"进程枚举失败：{ex.Message}", tag);
        }
    }

    private static async Task<ProbeOutcome> CheckServiceFailEventsAsync(string tag, CancellationToken ct)
    {
        const string query =
            "*[System[(EventID=7000 or EventID=7009 or EventID=7038) and TimeCreated[timediff(@SystemTime) <= 86400000]]]";

        var task = Task.Run(() => ProcessRunner.Run("wevtutil.exe",
            ["qe", "System", "/q:" + query, "/c:5", "/rd:true", "/f:text"], TimeSpan.FromSeconds(12)), ct);

        var result = await task.WaitAsync(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        if (!result.Ok && string.IsNullOrWhiteSpace(result.StdOut))
        {
            return Outcome.Skip("os.service_events",
                $"无法查询系统事件日志（需管理员或日志服务不可用）：{FirstLine(result.Combined)}", tag);
        }

        var matches = Regex.Matches(result.StdOut, @"Event\[", RegexOptions.IgnoreCase).Count;
        if (matches == 0)
        {
            return Outcome.Pass("os.service_events", "近 24h 无 7000/7009/7038 服务启动失败事件", key: "none", scope: tag);
        }

        var sample = FirstLine(result.StdOut);
        return Outcome.Warn("os.service_events", $"近 24h 有 {matches} 条服务启动失败事件（7000/7009/7038）：{sample}",
            advice: "事件日志是服务启动失败最可靠的证据；结合 4625 登录失败可确认是账户密码过期还是权限问题",
            key: "exists", scope: tag);
    }

    private static string FirstLine(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "(无输出)";
        var line = text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0) ?? "(无输出)";
        return line.Length > 160 ? line[..160] + "…" : line;
    }
}
