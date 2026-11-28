using System.Text;
using Gateway.Diagnostics.Abstractions;

namespace Gateway.Diagnostics.Cli;

/// <summary>生成可存档、可发给售后的单文件 HTML 报告（无外部依赖）。</summary>
public static class HtmlReportWriter
{
    public static string Write(AssessmentReport report, string path)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(path, Build(report), new UTF8Encoding(false));
        return path;
    }

    public static string Build(AssessmentReport report)
    {
        var sb = new StringBuilder();
        var (color, bg) = report.Verdict.Level switch
        {
            "ready" => ("#1a7f37", "#e8f5ec"),
            "risk" => ("#9a6700", "#fff8e1"),
            "not_recommended" => ("#bf6a02", "#fff4e5"),
            _ => ("#cf222e", "#ffebe9")
        };

        sb.Append("""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>网关宿主机体检报告</title>
<style>
:root{--fg:#1f2328;--muted:#656d76;--line:#d0d7de;--bg:#ffffff;--panel:#f6f8fa}
*{box-sizing:border-box}
body{margin:0;padding:32px 20px;font:14px/1.6 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;color:var(--fg);background:var(--bg)}
.wrap{max-width:1080px;margin:0 auto}
h1{font-size:20px;margin:0 0 4px}
h2{font-size:15px;margin:28px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.meta{color:var(--muted);font-size:12px}
.verdict{margin:18px 0;padding:16px 18px;border-radius:8px;border:1px solid var(--line)}
.verdict .score{font-size:32px;font-weight:700;line-height:1}
.verdict .level{font-size:18px;font-weight:600}
.blockers{margin:10px 0 0;padding-left:18px}
table{width:100%;border-collapse:collapse;margin:10px 0}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;font-size:13px}
th{background:var(--panel);font-weight:600;color:var(--muted)}
code,pre{font-family:ui-monospace,Consolas,monospace;font-size:12px}
pre{background:var(--panel);padding:10px;border-radius:6px;overflow:auto;white-space:pre-wrap}
.cat{margin:14px 0;padding:14px 16px;border:1px solid var(--line);border-radius:8px}
.cat h3{margin:0 0 8px;font-size:14px;display:flex;justify-content:space-between;align-items:center}
.bar{height:6px;background:var(--panel);border-radius:3px;overflow:hidden;margin:8px 0 12px}
.bar span{display:block;height:100%}
.item{padding:10px 0;border-top:1px dashed var(--line)}
.item:first-of-type{border-top:none}
.st-pass{color:#1a7f37}.st-warn{color:#9a6700}.st-fail{color:#cf222e}.st-skip{color:#656d76}
.tag{display:inline-block;padding:1px 6px;border-radius:999px;font-size:11px;border:1px solid var(--line);color:var(--muted);margin-left:6px}
.evi{color:var(--muted);font-size:12px;margin-top:3px;word-break:break-word}
.adv{color:#0550ae;font-size:12px;margin-top:3px}
.fix{margin-top:5px;background:#eef7ee;border:1px solid #c8e6c9;border-radius:4px;padding:6px 8px;font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all;color:#1a5e20}
.diff{background:#fff8e1;border-color:#f0d48a}
footer{margin-top:32px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
</style>
</head>
<body><div class="wrap">
""");

        sb.Append($"<h1>网关宿主机体检报告</h1><div class=\"meta\">")
            .Append(H(report.Context.Machine)).Append(" · ")
            .Append(H(report.Context.Os)).Append(" · ")
            .Append(H(report.Context.Identity)).Append("（").Append(report.Context.Elevated ? "已提权" : "未提权").Append("）· ")
            .Append(report.Mode).Append(" 模式 · ")
            .Append(report.GeneratedAt.ToString("yyyy-MM-dd HH:mm:ss")).Append(" · 耗时 ")
            .Append((report.ElapsedMs / 1000.0).ToString("0.0")).Append("s")
            .Append("</div>");

        sb.Append($"<div class=\"verdict\" style=\"border-color:{color};background:{bg}\">")
            .Append($"<div class=\"score\" style=\"color:{color}\">{report.Verdict.Score:0.0}<span style=\"font-size:14px\">/100</span></div>")
            .Append($"<div class=\"level\" style=\"color:{color}\">{H(report.Verdict.LevelText)}</div>");

        if (report.Verdict.Blockers.Count > 0)
        {
            sb.Append("<ul class=\"blockers\">");
            foreach (var blocker in report.Verdict.Blockers)
            {
                sb.Append($"<li><b>{H(blocker.Title)}</b>")
                    .Append(blocker.Evidence is null ? "" : $" — {H(breakWord(blocker.Evidence))}")
                    .Append("</li>");
            }

            sb.Append("</ul>");
        }
        else
        {
            sb.Append($"<div class=\"meta\">{H(report.Verdict.Summary)}</div>");
        }

        sb.Append("</div>");

        // 维度总览
        sb.Append("<h2>维度总览</h2><table><tr><th>维度</th><th>得分</th><th>通过/警告/失败</th><th>权重</th></tr>");
        foreach (var category in report.Categories)
        {
            if (!category.Evaluated) continue;
            var c = category.Fail > 0 ? "#cf222e" : category.Warn > 0 ? "#9a6700" : "#1a7f37";
            sb.Append($"<tr><td>{H(category.Name)}</td><td style=\"color:{c};font-weight:600\">{category.Score:0.0}</td>")
                .Append($"<td>{category.Pass} / {category.Warn} / {category.Fail}</td><td>{category.Weight}</td></tr>");
        }

        sb.Append("</table>");

        if (report.ServiceContext is { } sc)
        {
            sb.Append("<h2>双上下文</h2><table><tr><th>视角</th><th>身份</th><th>会话</th><th>时间</th></tr>");
            sb.Append($"<tr><td>用户视角</td><td>{H(report.Context.Identity)}</td><td>{report.Context.SessionId}</td><td>{report.GeneratedAt:HH:mm:ss}</td></tr>");
            sb.Append(sc.Available
                ? $"<tr><td>服务视角</td><td>{H(sc.Identity)}</td><td>{sc.SessionId}</td><td>{sc.CollectedAt:yyyy-MM-dd HH:mm:ss}（{sc.AgeMinutes} 分钟前）</td></tr>"
                : $"<tr><td>服务视角</td><td colspan=\"3\">不可用：{H(sc.Source)}</td></tr>");
            sb.Append("</table>");
        }

        // 明细
        sb.Append("<h2>检查明细</h2>");
        foreach (var category in report.Categories)
        {
            if (category.Outcomes.Count == 0) continue;
            var c = category.Fail > 0 ? "#cf222e" : category.Warn > 0 ? "#9a6700" : "#1a7f37";
            sb.Append("<div class=\"cat\">");
            sb.Append($"<h3><span>{H(category.Name)}</span><span style=\"color:{c}\">{category.Score:0.0} 分</span></h3>");
            sb.Append($"<div class=\"bar\"><span style=\"width:{(int)Math.Round(category.Score)}%;background:{c}\"></span></div>");

            foreach (var outcome in category.Outcomes.OrderBy(o => Severity(o.Status)))
            {
                var (cls, icon) = StatusStyle(outcome.Status);
                var value = outcome.Value.HasValue ? $" <span class=\"meta\">{outcome.Value:0.##}{H(outcome.Unit ?? "")}</span>" : "";
                sb.Append($"<div class=\"item\"><span class=\"{cls}\">{icon}</span> <b>{H(outcome.Title ?? outcome.ProbeId)}</b>{value}");
                if (outcome.IsBlocker && outcome.Status == ProbeStatus.Fail)
                    sb.Append("<span class=\"tag\" style=\"color:#cf222e;border-color:#cf222e\">阻塞</span>");

                if (report.ServiceOutcomes.TryGetValue(outcome.ProbeId, out var svc) && svc.Status != outcome.Status)
                {
                    var (sCls, sIcon) = StatusStyle(svc.Status);
                    sb.Append($"<span class=\"tag\">服务视角 <span class=\"{sCls}\">{sIcon}</span></span>");
                    if (!string.IsNullOrWhiteSpace(svc.Evidence))
                        sb.Append($"<div class=\"evi diff\">服务视角：{H(svc.Evidence)}</div>");
                }

                if (!string.IsNullOrWhiteSpace(outcome.Evidence))
                    sb.Append($"<div class=\"evi\">{H(outcome.Evidence)}</div>");
                if (!string.IsNullOrWhiteSpace(outcome.Advice))
                    sb.Append($"<div class=\"adv\">建议：{H(outcome.Advice)}</div>");
                if (!string.IsNullOrWhiteSpace(outcome.FixCommand))
                    sb.Append($"<div class=\"fix\">{H(outcome.FixCommand)}</div>");
                sb.Append("</div>");
            }

            sb.Append("</div>");
        }

        // 网络诊断
        if (report.Network.DiagnosticChain.Count > 0 || report.Network.PortMatrix.Count > 0)
        {
            sb.Append("<h2>网络诊断</h2>");
            if (report.Network.DiagnosticChain.Count > 0)
            {
                var chain = string.Join(" → ", report.Network.DiagnosticChain.Select(s =>
                    $"{H(s.Stage.ToUpperInvariant())} {StatusIcon(s.Status)}{(s.Ms.HasValue ? $" {s.Ms}ms" : "")}"));
                sb.Append($"<p>{chain}</p>");
                if (!string.IsNullOrWhiteSpace(report.Network.ChainConclusion))
                    sb.Append($"<div class=\"evi\">{H(report.Network.ChainConclusion)}</div>");
            }

            if (report.Network.PortMatrix.Count > 0)
            {
                sb.Append("<table><tr><th>端口</th><th>用途</th><th>结果</th><th>说明</th></tr>");
                foreach (var port in report.Network.PortMatrix)
                {
                    sb.Append($"<tr><td>{port.Port}</td><td>{H(port.Purpose)}</td>")
                        .Append($"<td>{(port.Reachable ? "✅" : "⛔")} {(port.Ms.HasValue ? port.Ms + "ms" : "")}</td>")
                        .Append($"<td>{H(port.Note ?? port.Error ?? "")}</td></tr>");
                }

                sb.Append("</table>");
            }

            if (report.Network.Firewall is { } fw)
            {
                sb.Append($"<p class=\"meta\">防火墙：域={(fw.Domain == true ? "启用" : "关闭")} 专用={(fw.Private == true ? "启用" : "关闭")} " +
                          $"公用={(fw.Public == true ? "启用" : "关闭")}｜出站默认={H(fw.OutboundDefault)}" +
                          (fw.ThirdPartySecurity is null ? "" : $"｜第三方安全软件：{H(fw.ThirdPartySecurity)}") + "</p>");
            }
        }

        if (report.Warnings.Count > 0)
        {
            sb.Append("<h2>体检自身提示</h2><ul>");
            foreach (var warning in report.Warnings) sb.Append($"<li>{H(warning)}</li>");
            sb.Append("</ul>");
        }

        sb.Append($"<footer>规则版本 {H(report.RulesVersion)} · Schema v{report.SchemaVersion} · " +
                  $"机器指纹 {H(report.Context.Fingerprint)} · 工具版本 {H(report.Context.ToolVersion)}<br>" +
                  "本报告不包含用户名明文、明文文件路径与设备 ID；机器指纹为不可逆哈希前 16 位。</footer>");
        sb.Append("</div></body></html>");
        return sb.ToString();
    }

    private static int Severity(ProbeStatus status) => status switch
    {
        ProbeStatus.Fail => 0,
        ProbeStatus.Warn => 1,
        ProbeStatus.Error => 2,
        ProbeStatus.Skipped => 3,
        ProbeStatus.Unsupported => 4,
        _ => 5
    };

    private static (string cls, string icon) StatusStyle(ProbeStatus status) => status switch
    {
        ProbeStatus.Pass => ("st-pass", "✅"),
        ProbeStatus.Warn => ("st-warn", "⚠️"),
        ProbeStatus.Fail => ("st-fail", "⛔"),
        ProbeStatus.Error => ("st-skip", "？"),
        _ => ("st-skip", "–")
    };

    private static string StatusIcon(string status) => status switch
    {
        "pass" => "✅",
        "warn" => "⚠️",
        "fail" => "⛔",
        _ => "–"
    };

    private static string H(string? text) => string.IsNullOrEmpty(text)
        ? ""
        : text.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");

    private static string breakWord(string text) => text;
}
