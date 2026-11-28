using System.Text;
using System.Text.Json;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Runtime;

namespace Gateway.Diagnostics.Cli;

internal static class Program
{
    private const string ToolVersion = "1.1.0";

    private static async Task<int> Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch
        {
            // 输出被重定向时可能失败，不影响体检
        }

        try
        {
            return await RunAsync(args).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("体检执行失败：" + ex);
            return 4;
        }
    }

    private static async Task<int> RunAsync(string[] args)
    {
        var cli = CliArgs.Parse(args);
        if (cli.Has("help") || cli.Has("h"))
        {
            PrintUsage();
            return 0;
        }

        var ruleSet = LoadRules();

        if (cli.Has("self-test"))
        {
            return SelfTest.Run(ruleSet);
        }

        if (cli.Has("calibrate"))
        {
            return Calibrate(ruleSet);
        }

        var options = BuildOptions(cli, ruleSet);
        var flags = new RunFlags
        {
            ServiceSelfCheck = cli.Has("service-selfcheck"),
            NoServiceContext = cli.Has("no-service-context"),
            Json = cli.Get("json"),
            Html = cli.Get("html"),
            Zip = cli.Get("zip"),
            OutDir = cli.Get("out-dir"),
            IncludeDxDiag = cli.Has("dxdiag")
        };

        var scope = flags.ServiceSelfCheck ? ProbeContextScope.ServiceOnly : ProbeContextScope.UserSession;
        if (flags.ServiceSelfCheck) options.DisableBenchmarks = true;

        Console.WriteLine();
        Console.WriteLine(flags.ServiceSelfCheck
            ? "▶ 服务侧自检（Session 0 子集，不跑磁盘/CPU 基准）…"
            : $"▶ 开始体检（{(options.Mode == CheckMode.Deep ? "深度" : "快速")}模式，预算 {options.TotalBudgetSeconds}s）…");

        var ctx = new ProbeContext(options, scope);
        var orchestrator = new ProbeOrchestrator();
        var loadBefore = CpuLoad.Sample(TimeSpan.FromMilliseconds(400));
        var run = await orchestrator.RunAsync(ProbeRegistry.Create(), ctx).ConfigureAwait(false);
        var loadAfter = CpuLoad.Sample(TimeSpan.FromMilliseconds(400));

        var engine = new RuleEngine(ruleSet);
        var applied = new List<ProbeOutcome>();
        foreach (var outcome in run.Outcomes)
        {
            applied.Add(engine.Apply(outcome));
        }

        var missingReason = scope == ProbeContextScope.ServiceOnly
            ? "服务侧自检不采集此项（只跑权限/路径/网络等轻量项）"
            : "本次上下文未采集此项";
        applied.AddRange(engine.FillMissing(applied, missingReason));

        var builder = new ReportBuilder(ruleSet);
        var report = builder.Build(options, ctx, new ProbeRunResult(applied, run.Warnings, run.ElapsedMs));

        // PRS §7.1：检测时系统负载高，结果偏保守，必须显式提示，避免误判机器
        var peakLoad = Math.Max(loadBefore, loadAfter);
        if (peakLoad > 60)
        {
            report.Warnings.Add($"检测时系统 CPU 占用 {peakLoad:0.#}%（>60%），本次结果可能偏保守，建议空闲时复测");
        }

        if (flags.ServiceSelfCheck)
        {
            var selfPath = Path.Combine(options.ServiceSelfCheckDirectory, "selfcheck.json");
            ReportWriter.WriteJson(report, selfPath);
            report.ServiceContext = new ServiceContextInfo
            {
                Available = true,
                CollectedAt = report.GeneratedAt,
                Identity = report.Context.Identity,
                SessionId = report.Context.SessionId,
                Source = "本次服务侧自检",
                AgeMinutes = 0
            };
            ConsoleRenderer.Render(report, null, null, null, selfPath);
            Console.WriteLine($"服务侧自检完成，耗时 {(report.ElapsedMs / 1000.0):0.0}s；" +
                              $"该文件供主程序在 30 分钟内读取并并排展示。");
            return report.Verdict.Level == "not_ready" ? 2 : 0;
        }

        // 双上下文合并：读取 ≤30 分钟的服务侧自检
        if (!flags.NoServiceContext)
        {
            var selfPath = Path.Combine(options.ServiceSelfCheckDirectory, "selfcheck.json");
            var serviceReport = ReportWriter.TryLoad(selfPath);
            ReportBuilder.MergeServiceContext(report, serviceReport,
                serviceReport is null ? "未找到服务侧自检结果（服务可能刚安装或自检失败）" : selfPath,
                TimeSpan.FromMinutes(30));
        }

        var outDir = flags.OutDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Gateway", "diagnostics");
        Directory.CreateDirectory(outDir);

        var jsonPath = flags.Json ?? Path.Combine(outDir, "report.json");
        ReportWriter.WriteJson(report, jsonPath);

        string? htmlPath = null;
        if (!string.IsNullOrWhiteSpace(flags.Html))
        {
            htmlPath = flags.Html == "auto" ? Path.Combine(outDir, "report.html") : flags.Html!;
            HtmlReportWriter.Write(report, htmlPath);
        }

        string? zipPath = null;
        if (!string.IsNullOrWhiteSpace(flags.Zip))
        {
            zipPath = flags.Zip == "auto"
                ? Path.Combine(outDir, $"gwdiag-{DateTime.Now:yyyyMMdd-HHmmss}.zip")
                : flags.Zip!;
            var selfPath = Path.Combine(options.ServiceSelfCheckDirectory, "selfcheck.json");
            DiagnosticPackage.Build(report, options, jsonPath, File.Exists(selfPath) ? selfPath : null, zipPath,
                flags.IncludeDxDiag);
        }

        ConsoleRenderer.Render(report, jsonPath, htmlPath, zipPath, null);

        return report.Verdict.Level switch
        {
            "not_ready" => 2,
            "risk" or "not_recommended" => 1,
            _ => 0
        };
    }

    private static int Calibrate(RuleSet rules)
    {
        Console.WriteLine();
        Console.WriteLine("▶ CPU 基准校准：3 次 1.5s 采样，取中位数（结果是相对分，不是绝对跑分）");
        Console.WriteLine();
        var samples = new List<double>();
        for (var i = 0; i < 3; i++)
        {
            var measurement = Gateway.Diagnostics.Probes.CpuBenchmark.Measure(TimeSpan.FromSeconds(1.5),
                CancellationToken.None);
            samples.Add(measurement.OpsPerMs);
            Console.WriteLine($"  第 {i + 1} 次：{measurement.OpsPerMs:0} ops/ms");
        }

        samples.Sort();
        var median = samples[1];
        Console.WriteLine();
        Console.WriteLine($"  中位数：{median:0} ops/ms｜当前 rules.json 基准：{rules.CpuBaselineOpsPerMs:0}");
        Console.WriteLine($"  若以本机为基准机（=100 分），把 rules.json 的 cpuBaselineOpsPerMs 改为 {median:0}");
        Console.WriteLine("  提示：PRS §2 要求上线 1–2 个月后用现场上报数据回归校准，基准机建议统一为 i5-8250U 级别");
        return 0;
    }

    private static RuleSet LoadRules()
    {
        var local = Path.Combine(AppContext.BaseDirectory, "rules.json");
        if (File.Exists(local)) return RuleSet.Load(local);

        using var stream = typeof(RuleSet).Assembly.GetManifestResourceStream("Gateway.Diagnostics.rules.json");
        if (stream is null) throw new FileNotFoundException("找不到 rules.json（应与程序同目录发布）");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return RuleSet.Parse(reader.ReadToEnd());
    }

    private static HostCheckOptions BuildOptions(CliArgs cli, RuleSet ruleSet)
    {
        var options = new HostCheckOptions();

        var configPath = cli.Get("config");
        if (configPath is null)
        {
            var fallback = Path.Combine(Environment.CurrentDirectory, "gwcheck.json");
            if (File.Exists(fallback)) configPath = fallback;
        }

        if (configPath is not null && File.Exists(configPath))
        {
            try
            {
                var json = File.ReadAllText(configPath);
                var fromFile = JsonSerializer.Deserialize<HostCheckOptions>(json, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true,
                    ReadCommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true
                });
                if (fromFile is not null) options = fromFile;
                Console.WriteLine($"  已加载配置文件：{configPath}");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"  配置文件解析失败，忽略：{ex.Message}");
            }
        }

        if (cli.Get("data-dir") is { } dataDir) options.DataDirectory = dataDir;
        if (cli.Get("log-dir") is { } logDir) options.LogDirectory = logDir;
        if (cli.Get("config-dir") is { } configDir) options.ConfigDirectory = configDir;
        if (cli.Get("reg") is { } reg) options.RegistryConfigPath = reg;
        if (cli.Get("broker") is { } broker) options.BrokerHost = broker;
        if (cli.Get("service") is { } service) options.ServiceName = service;
        if (cli.Get("product") is { } product) options.ProductName = product;
        if (cli.Get("exe") is { } exe) options.ExecutableName = exe;
        if (cli.Get("mqtt-user") is { } user) options.MqttUserName = user;
        if (cli.Get("mqtt-pass") is { } pass) options.MqttPassword = pass;
        if (cli.Get("log-source") is { } logSource) options.LogSourceDirectory = logSource;
        if (cli.Get("selfcheck-dir") is { } selfDir) options.ServiceSelfCheckDirectory = selfDir;

        if (cli.Get("ports") is { } ports)
        {
            options.BrokerPorts = ports.Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(p => int.TryParse(p.Trim(), out var value) ? value : 0)
                .Where(p => p is > 0 and < 65536)
                .ToArray();
        }

        if (cli.Get("http-port") is { } httpPort && int.TryParse(httpPort, out var hp)) options.LocalHttpPort = hp;
        if (cli.Get("vid") is { } vid) options.ExpectedSerialVids = Split(vid);
        if (cli.Get("pid") is { } pid) options.ExpectedSerialPids = Split(pid);
        if (cli.Get("timeout") is { } timeout && int.TryParse(timeout, out var seconds)) options.TotalBudgetSeconds = seconds;

        if (cli.Has("deep")) options.Mode = CheckMode.Deep;
        if (cli.Has("quick")) options.Mode = CheckMode.Quick;
        if (cli.Has("no-bench")) options.DisableBenchmarks = true;
        if (cli.Has("ble")) options.BleMode = true;

        options.Normalize();
        if (options.CpuBaselineOpsPerMs <= 0) options.CpuBaselineOpsPerMs = ruleSet.CpuBaselineOpsPerMs;
        return options;
    }

    private static string[] Split(string text) =>
        text.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).ToArray();

    private static void PrintUsage()
    {
        Console.WriteLine($"""
网关宿主机体检工具 gwcheck v{ToolVersion}
用法：gwcheck [选项]

运行参数
  --data-dir <path>       业务数据目录（默认 %ProgramData%\Gateway\data）
  --log-dir <path>        日志目录（默认 %ProgramData%\Gateway\logs）
  --config-dir <path>     配置目录（默认 %ProgramData%\Gateway\config）
  --reg <path>            注册表配置项（默认 HKEY_CURRENT_USER\Software\Gateway）
  --service <name>        服务名（默认 GatewayService）
  --product <name>        产品名，用于 VirtualStore 检测（默认 Gateway）
  --exe <name>            主程序文件名（默认 Gateway.exe）
  --log-source <path>     诊断包里抓取的日志目录（默认同 --log-dir）

网络
  --broker <host>         broker 域名/IP；不填则跳过网络分层链（不判红）
  --ports 8883,443,1883   端口矩阵（默认这三个）
  --mqtt-user <user>      MQTT 用户名（可选）
  --mqtt-pass <pass>      MQTT 密码（可选）
  --http-port <port>      本地管理接口端口（用于 urlacl/入站规则检查）

设备
  --vid 1A86 --pid 7523   探测器 USB VID/PID（十六进制，可逗号分隔）
  --ble                   启用 BLE 模式（BLE 不支持时判阻塞）

模式
  --quick                 快速模式（默认，预算 20s）
  --deep                  深度模式（预算 90s，基准更充分）
  --no-bench              禁用磁盘/CPU 基准
  --timeout <seconds>     覆盖总预算

输出
  --json <path>           报告 JSON 路径（默认 %LOCALAPPDATA%\Gateway\diagnostics\report.json）
  --html <path|auto>      额外输出 HTML 报告
  --zip <path|auto>       导出诊断包（含防火墙/urlacl/icacls/powercfg/串口/日志）
  --dxdiag                诊断包内附 dxdiag 摘要（较慢）
  --out-dir <dir>         输出目录

服务侧
  --service-selfcheck     以服务侧子集运行，写 %ProgramData%\Gateway\diagnostics\selfcheck.json
  --selfcheck-dir <dir>   服务侧自检结果目录（默认 %ProgramData%\Gateway\diagnostics）
  --no-service-context    不读取服务侧自检结果
  --config <file>         从 gwcheck.json 读取参数（默认读取当前目录同名文件）

其他
  --self-test             规则引擎/评分/双上下文自测
  --calibrate             校准 CPU 单线程基准分（打印建议的 cpuBaselineOpsPerMs）
  --help                  显示本帮助

退出码：0=推荐安装 1=有风险 2=存在阻塞项 4=执行失败
""");
    }
}

internal sealed class RunFlags
{
    public bool ServiceSelfCheck { get; init; }
    public bool NoServiceContext { get; init; }
    public string? Json { get; init; }
    public string? Html { get; init; }
    public string? Zip { get; init; }
    public string? OutDir { get; init; }
    public bool IncludeDxDiag { get; init; }
}

internal sealed class CliArgs
{
    private readonly Dictionary<string, string?> _values = new(StringComparer.OrdinalIgnoreCase);

    public static CliArgs Parse(string[] args)
    {
        var result = new CliArgs();
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith('-')) continue;

            var name = arg.TrimStart('-');
            string? value = null;
            var eq = name.IndexOf('=');
            if (eq > 0)
            {
                value = name[(eq + 1)..];
                name = name[..eq];
            }
            else if (i + 1 < args.Length && !args[i + 1].StartsWith('-'))
            {
                value = args[i + 1];
                i++;
            }

            result._values[name] = value;
        }

        return result;
    }

    public bool Has(string name) => _values.ContainsKey(name);

    public string? Get(string name) => _values.TryGetValue(name, out var value) ? value : null;
}
