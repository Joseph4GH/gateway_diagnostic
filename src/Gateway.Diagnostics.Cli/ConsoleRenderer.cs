using System.Text;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Runtime;

namespace Gateway.Diagnostics.Cli;

/// <summary>
/// 控制台报告渲染。结构按 PRS §7.1：
/// 结论置顶 + 阻塞项写进摘要行 + 权限项双列（用户视角/服务视角）+ 每条失败带可复制修复命令。
/// </summary>
public static class ConsoleRenderer
{
    private const string Reset = "\u001b[0m";
    private const string Bold = "\u001b[1m";
    private const string Dim = "\u001b[2m";
    private const string Red = "\u001b[31m";
    private const string Green = "\u001b[32m";
    private const string Yellow = "\u001b[33m";
    private const string Cyan = "\u001b[36m";
    private const string Gray = "\u001b[90m";

    public static void Render(AssessmentReport report, string? jsonPath, string? htmlPath, string? zipPath,
        string? serviceSelfCheckPath)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var line = new string('═', 72);

        Console.WriteLine();
        Console.WriteLine(line);
        Console.WriteLine($"  {Bold}网关宿主机体检{Reset}  v{report.Context.ToolVersion} · {report.Mode} 模式 · " +
                          $"{report.GeneratedAt:yyyy-MM-dd HH:mm:ss}  " +
                          $"{Dim}(耗时 {report.ElapsedMs / 1000.0:0.0}s){Reset}");
        Console.WriteLine();

        var (icon, color) = VerdictStyle(report.Verdict.Level);
        Console.WriteLine($"  结论：{color}{Bold}{icon} {report.Verdict.LevelText}{Reset}" +
                          $"    评分 {color}{Bold}{report.Verdict.Score:0.0}{Reset}/100");

        if (report.Verdict.Blockers.Count > 0)
        {
            Console.WriteLine($"  {Red}硬性限制{Reset}：{string.Join(" · ", report.Verdict.Blockers.Select(b => b.Title))}");
        }
        else
        {
            Console.WriteLine($"  {Dim}{report.Verdict.Summary}{Reset}");
        }

        var sc = report.ServiceContext;
        var serviceText = sc is null
            ? "未读取"
            : sc.Available
                ? $"{Green}✅ 可用{Reset} {Dim}{sc.Identity} · 会话 {sc.SessionId} · {sc.AgeMinutes} 分钟前{Reset}"
                : $"{Gray}不可用{Reset} {Dim}{sc.Source}{Reset}";

        Console.WriteLine($"  身份：{report.Context.Identity}（{ElevationText(report.Context.Elevated)}）" +
                          $" 会话 {report.Context.SessionId}   {Dim}服务视角：{Reset}{serviceText}");
        Console.WriteLine(line);

        foreach (var category in report.Categories)
        {
            RenderCategory(report, category);
        }

        RenderNetwork(report);
        RenderFooter(report, jsonPath, htmlPath, zipPath, serviceSelfCheckPath);
    }

    private static void RenderCategory(AssessmentReport report, CategoryResult category)
    {
        if (!category.Evaluated && category.Outcomes.Count == 0) return;

        var hasFail = category.Fail > 0;
        var hasWarn = category.Warn > 0;
        var color = hasFail ? Red : hasWarn ? Yellow : Green;
        var icon = hasFail ? "⛔" : hasWarn ? "⚠" : "✅";

        var dual = DualLabel(report, category);
        Console.WriteLine();
        Console.WriteLine($"  {color}{Bold}{icon} {category.Name}{Reset}  {color}{category.Score:0.0} 分{Reset}" +
                          $"  {Dim}(权重 {category.Weight}){Reset}{dual}");

        var scored = category.Outcomes.Where(o => o.Status is ProbeStatus.Fail or ProbeStatus.Warn).ToList();
        foreach (var outcome in scored)
        {
            RenderOutcome(report, outcome);
        }

        var passed = category.Pass;
        var skipped = category.Skipped + category.Error;
        var summary = new List<string>();
        if (passed > 0) summary.Add($"{passed} 项通过");
        if (skipped > 0) summary.Add($"{skipped} 项未检测");
        if (summary.Count > 0)
        {
            Console.WriteLine($"     {Gray}{string.Join(" · ", summary)}{Reset}");
        }
    }

    private static string DualLabel(AssessmentReport report, CategoryResult category)
    {
        if (report.ServiceContext is not { Available: true }) return "";
        var compared = category.Outcomes
            .Where(o => report.ServiceOutcomes.ContainsKey(o.ProbeId))
            .ToList();
        if (compared.Count == 0) return "";

        static bool Definitive(ProbeStatus status) =>
            status is ProbeStatus.Pass or ProbeStatus.Warn or ProbeStatus.Fail;

        var definitivePairs = compared
            .Where(o => Definitive(o.Status) && Definitive(report.ServiceOutcomes[o.ProbeId].Status))
            .ToList();
        var mismatches = definitivePairs.Count(o => report.ServiceOutcomes[o.ProbeId].Status != o.Status);

        static string Mark(IEnumerable<ProbeOutcome> outcomes)
        {
            var list = outcomes.ToList();
            if (list.Any(o => o.Status == ProbeStatus.Fail)) return "⛔";
            if (list.Any(o => o.Status == ProbeStatus.Warn)) return "⚠";
            return "✅";
        }

        var text = $"  {Dim}[用户视角 {Mark(compared)}] [服务视角 {Mark(compared.Select(o => report.ServiceOutcomes[o.ProbeId]))}]{Reset}";
        if (mismatches > 0) text += $"  {Yellow}↑{mismatches} 项不一致{Reset}";
        return text;
    }

    private static void RenderOutcome(AssessmentReport report, ProbeOutcome outcome)
    {
        var (icon, color) = outcome.Status switch
        {
            ProbeStatus.Fail => ("⛔", Red),
            ProbeStatus.Warn => ("⚠", Yellow),
            _ => ("•", Gray)
        };

        var valueText = outcome.Value.HasValue
            ? $"  {Dim}{outcome.Value:0.##}{(string.IsNullOrEmpty(outcome.Unit) ? "" : " " + outcome.Unit)}{Reset}"
            : "";
        Console.WriteLine($"     {color}{icon}{Reset} {outcome.Title ?? outcome.ProbeId}{valueText}");

        if (!string.IsNullOrWhiteSpace(outcome.Evidence))
        {
            Console.WriteLine($"        {Dim}{outcome.Evidence}{Reset}");
        }

        // 双视角不一致时直接给出服务侧结论（本功能最独特的价值）
        if (report.ServiceContext is { Available: true }
            && report.ServiceOutcomes.TryGetValue(outcome.ProbeId, out var serviceOutcome)
            && serviceOutcome.Status != outcome.Status)
        {
            var (sIcon, sColor) = serviceOutcome.Status switch
            {
                ProbeStatus.Fail => ("⛔", Red),
                ProbeStatus.Warn => ("⚠", Yellow),
                ProbeStatus.Pass => ("✅", Green),
                _ => ("•", Gray)
            };
            Console.WriteLine($"        {sColor}服务视角 {sIcon}{Reset} {Dim}{serviceOutcome.Evidence}{Reset}");
        }

        if (!string.IsNullOrWhiteSpace(outcome.Advice))
        {
            Console.WriteLine($"        {Cyan}→ 建议：{outcome.Advice}{Reset}");
        }

        if (!string.IsNullOrWhiteSpace(outcome.FixCommand))
        {
            Console.WriteLine($"        {Green}复制修复命令：{Reset}{outcome.FixCommand}");
        }
    }

    private static void RenderNetwork(AssessmentReport report)
    {
        var net = report.Network;
        if (net.DiagnosticChain.Count == 0 && net.PortMatrix.Count == 0 && net.Firewall is null) return;

        Console.WriteLine();
        Console.WriteLine($"  {Bold}网络诊断明细{Reset}");

        if (net.DiagnosticChain.Count > 0)
        {
            var chain = net.DiagnosticChain.Select(s =>
            {
                var icon = s.Status switch
                {
                    "pass" => $"{Green}✅{Reset}",
                    "warn" => $"{Yellow}⚠{Reset}",
                    "fail" => $"{Red}⛔{Reset}",
                    _ => $"{Gray}–{Reset}"
                };
                var ms = s.Ms.HasValue ? $" {Dim}{s.Ms}ms{Reset}" : "";
                return $"{StageName(s.Stage)} {icon}{ms}";
            });
            Console.WriteLine($"     分层链：{string.Join(" → ", chain)}");
            if (!string.IsNullOrWhiteSpace(net.ChainConclusion))
            {
                Console.WriteLine($"     {Dim}{net.ChainConclusion}{Reset}");
            }
        }

        if (net.PortMatrix.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine($"     {Dim}{"端口",-7}{"用途",-22}{"结果",-10}说明{Reset}");
            foreach (var port in net.PortMatrix)
            {
                var ok = port.Reachable;
                var result = ok ? $"{Green}✅ {port.Ms}ms{Reset}" : $"{Red}⛔{Reset}";
                var note = port.Note ?? port.Error ?? "";
                Console.WriteLine($"     {port.Port,-7}{port.Purpose,-22}{result,-18}{Dim}{note}{Reset}");
            }
        }

        if (net.Firewall is { } fw)
        {
            Console.WriteLine();
            Console.WriteLine($"     防火墙：域={OnOff(fw.Domain)} 专用={OnOff(fw.Private)} 公用={OnOff(fw.Public)}" +
                              $"｜出站默认={fw.OutboundDefault}｜本程序规则 {fw.AppRules.Count} 条" +
                              $"{(fw.ThirdPartySecurity is null ? "" : $"｜第三方安全软件：{fw.ThirdPartySecurity}")}");
        }
    }

    private static void RenderFooter(AssessmentReport report, string? jsonPath, string? htmlPath, string? zipPath,
        string? serviceSelfCheckPath)
    {
        var skipped = report.Outcomes.Count(o => o.Status is ProbeStatus.Skipped or ProbeStatus.Unsupported);
        var errors = report.Outcomes.Count(o => o.Status == ProbeStatus.Error);

        Console.WriteLine();
        Console.WriteLine(new string('─', 72));
        var summary = $"共 {report.Outcomes.Count} 项检查：通过 {report.Outcomes.Count(o => o.Status == ProbeStatus.Pass)}" +
                      $" · 警告 {report.Outcomes.Count(o => o.Status == ProbeStatus.Warn)}" +
                      $" · 失败 {report.Outcomes.Count(o => o.Status == ProbeStatus.Fail)}" +
                      $" · 未检测 {skipped + errors}";
        Console.WriteLine($"  {Dim}{summary}{Reset}");

        if (report.Warnings.Count > 0)
        {
            Console.WriteLine($"  {Yellow}体检自身提示：{Reset}{Dim}{string.Join("；", report.Warnings)}{Reset}");
        }

        Console.WriteLine($"  {Dim}规则版本 {report.RulesVersion} · 指纹 {report.Context.Fingerprint} · " +
                          $"OS {report.Context.Os}{Reset}");

        if (jsonPath is not null) Console.WriteLine($"  {Green}报告已保存：{Reset}{jsonPath}");
        if (htmlPath is not null) Console.WriteLine($"  {Green}HTML 报告：{Reset}{htmlPath}");
        if (zipPath is not null) Console.WriteLine($"  {Green}诊断包：{Reset}{zipPath}");
        if (serviceSelfCheckPath is not null)
            Console.WriteLine($"  {Green}服务侧自检已写入：{Reset}{serviceSelfCheckPath}");
        Console.WriteLine();
    }

    private static (string icon, string color) VerdictStyle(string level) => level switch
    {
        "ready" => ("✅", Green),
        "risk" => ("⚠", Yellow),
        "not_recommended" => ("⚠", Yellow),
        _ => ("⛔", Red)
    };

    private static string ElevationText(bool elevated) => elevated ? "已提权" : "未提权";

    private static string StageName(string stage) => stage switch
    {
        "dns" => "DNS",
        "tcp" => "TCP",
        "tls" => "TLS",
        "connack" => "CONNACK",
        "publish" => "PUBACK",
        _ => stage
    };

    private static string OnOff(bool? value) => value switch
    {
        true => "启用",
        false => "关闭",
        _ => "未知"
    };
}
