using System.Diagnostics;
using System.Text.RegularExpressions;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;

namespace Gateway.Diagnostics.Probes;

/// <summary>
/// 防火墙：COM INetFwPolicy2 优先，失败退回 netsh 文本解析。
/// 必须接受的现实：360/火绒/EDR 的过滤在内核驱动层，API 查不到，所以这里的结论只用于「解释原因」，
/// 最终判定永远以真实 TCP 连接（NetworkProbe）为准。
/// </summary>
public sealed class FirewallProbe : ProbeBase
{
    private const int ProfileDomain = 1;
    private const int ProfilePrivate = 2;
    private const int ProfilePublic = 4;

    public override string Id => "probe.firewall";
    public override string Category => "network";
    public override ProbeGroup Group => ProbeGroup.QuickLocal;
    public override TimeSpan Timeout => TimeSpan.FromSeconds(20);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var info = TryReadViaCom(ctx) ?? TryReadViaNetsh(ctx);

        var security = DetectThirdPartySecurity();
        if (info is not null) info.ThirdPartySecurity = security;

        if (ctx.Bag.TryGetValue("network.section", out var section) && section is NetworkSection net)
        {
            net.Firewall = info;
        }

        if (info is null)
        {
            return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
            [
                Outcome.Skip("net.firewall_outbound", "无法读取防火墙策略（COM 与 netsh 均失败）", tag),
                Outcome.Skip("net.firewall_app_rule", "无法读取防火墙规则", tag)
            ]);
        }

        var outcomes = new List<ProbeOutcome>();

        var profiles = $"域={OnOff(info.Domain)} 专用={OnOff(info.Private)} 公用={OnOff(info.Public)}";
        var outboundBlocked = info.OutboundDefault == "block";
        var hasAppBlock = info.AppBlockRulePresent == true;

        var outboundKey = hasAppBlock ? "block" : outboundBlocked ? "block" : info.AppRules.Count > 0 ? "default_allow_with_rules" : "not_blocked";
        outcomes.Add(outboundKey switch
        {
            "block" => Outcome.Fail("net.firewall_outbound",
                $"防火墙：{profiles}｜出站默认策略={info.OutboundDefault}" +
                (hasAppBlock ? "｜存在针对本程序的 BLOCK 规则" : ""),
                advice: "出站被拦截会导致端口全红。加一条放行规则，或让 IT 放行网关进程",
                fix: $@"netsh advfirewall firewall add rule name=""Allow {ctx.Options.ExecutableName} Out"" dir=out program=""{Environment.ProcessPath}"" action=allow",
                key: outboundKey, scope: tag),
            "default_allow_with_rules" => Outcome.Warn("net.firewall_outbound",
                $"防火墙：{profiles}｜出站默认放行，但存在 {info.AppRules.Count} 条针对本程序的规则",
                advice: "逐条确认这些规则没有在特定端口/配置文件上拦截流量",
                key: outboundKey, scope: tag),
            _ => Outcome.Pass("net.firewall_outbound", $"防火墙：{profiles}｜出站默认策略={info.OutboundDefault}",
                key: outboundKey, scope: tag)
        });

        outcomes.Add(hasAppBlock
            ? Outcome.Fail("net.firewall_app_rule",
                $"命中针对本程序的 BLOCK 规则：{string.Join("; ", info.AppRules.Where(r => r.Action == "block").Select(r => r.Name))}",
                advice: "删除或禁用该规则后再测；企业策略下发的规则需要 IT 调整",
                blocker: true, key: "blocked", scope: tag)
            : info.AppAllowRulePresent == true
                ? Outcome.Pass("net.firewall_app_rule",
                    $"存在针对本程序的放行规则：{string.Join("; ", info.AppRules.Where(r => r.Action == "allow").Select(r => r.Name))}",
                    key: "allowed", scope: tag)
                : Outcome.Pass("net.firewall_app_rule", "没有针对本程序的显式防火墙规则", key: "none", scope: tag));

        if (!string.IsNullOrEmpty(security))
        {
            outcomes.Add(Outcome.Warn("net.third_party_security",
                $"检测到第三方安全软件：{security}（其网络拦截无法通过系统接口判断，只能靠实测失败反推）",
                advice: "若端口实测全红但防火墙策略正常，优先怀疑安全软件并临时退出复测",
                key: "present", scope: tag));
        }

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>(outcomes);
    }

    private static FirewallInfo? TryReadViaCom(IProbeContext ctx)
    {
        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (type is null) return null;
            dynamic policy = Activator.CreateInstance(type)!;

            var info = new FirewallInfo
            {
                Domain = policy.FirewallEnabled[ProfileDomain],
                Private = policy.FirewallEnabled[ProfilePrivate],
                Public = policy.FirewallEnabled[ProfilePublic],
                Source = "com"
            };

            var outbound = (int)policy.DefaultOutboundAction;
            info.OutboundDefault = outbound == 1 ? "allow" : outbound == 0 ? "block" : $"unknown({outbound})";

            var exeName = ctx.Options.ExecutableName;
            var selfPath = Environment.ProcessPath;

            var rules = new List<FirewallRuleRef>();
            var block = false;
            var allow = false;
            var inboundAllowed = false;

            foreach (dynamic rule in policy.Rules)
            {
                string? app = null;
                try { app = rule.ApplicationName as string; } catch { /* 部分规则无该属性 */ }
                if (string.IsNullOrEmpty(app)) continue;

                var appName = Path.GetFileName(app);
                var matches = string.Equals(appName, exeName, StringComparison.OrdinalIgnoreCase)
                              || (selfPath is not null && app.Equals(selfPath, StringComparison.OrdinalIgnoreCase));
                if (!matches) continue;

                var actionValue = 1;
                try { actionValue = (int)rule.Action; } catch { }
                var directionValue = 1;
                try { directionValue = (int)rule.Direction; } catch { }

                var entry = new FirewallRuleRef
                {
                    Action = actionValue == 1 ? "allow" : "block",
                    Name = rule.Name as string ?? "(unnamed)",
                    Direction = directionValue == 1 ? "in" : "out",
                    Protocol = SafeString(() => rule.Protocol.ToString()),
                    LocalPorts = SafeString(() => rule.LocalPorts as string)
                };

                if (entry.Action == "block") block = true;
                else allow = true;

                if (entry.Direction == "in" && ctx.Options.LocalHttpPort > 0
                    && entry.LocalPorts is not null && entry.LocalPorts.Contains(ctx.Options.LocalHttpPort.ToString()))
                {
                    inboundAllowed = true;
                }

                if (rules.Count < 12) rules.Add(entry);
            }

            info.AppRules = rules;
            info.AppBlockRulePresent = block;
            info.AppAllowRulePresent = allow;
            _ = inboundAllowed;

            return info;
        }
        catch
        {
            return null;
        }
    }

    private static string? SafeString(Func<string?> getter)
    {
        try
        {
            return getter();
        }
        catch
        {
            return null;
        }
    }

    private static FirewallInfo? TryReadViaNetsh(IProbeContext ctx)
    {
        var result = ProcessRunner.Run("netsh.exe", ["advfirewall", "show", "allprofiles"],
            TimeSpan.FromSeconds(12));
        if (!result.Ok || string.IsNullOrWhiteSpace(result.StdOut)) return null;

        var text = result.StdOut;
        var info = new FirewallInfo { Source = "netsh" };

        // 按 profile 段落切分（中英文都兼容）
        info.Domain = ParseProfileState(text, ["Domain", "域"]);
        info.Private = ParseProfileState(text, ["Private", "专用"]);
        info.Public = ParseProfileState(text, ["Public", "公用"]);

        if (text.Contains("BlockOutbound", StringComparison.OrdinalIgnoreCase)
            || Regex.IsMatch(text, @"出站.*阻止|Outbound.*Block", RegexOptions.IgnoreCase))
        {
            info.OutboundDefault = "block";
        }
        else if (text.Contains("AllowOutbound", StringComparison.OrdinalIgnoreCase)
                 || Regex.IsMatch(text, @"出站.*允许|Outbound.*Allow", RegexOptions.IgnoreCase))
        {
            info.OutboundDefault = "allow";
        }

        // 规则明细需要 netsh advfirewall firewall show rule name=all，太重，这里只给出策略态
        info.AppBlockRulePresent = false;
        info.AppAllowRulePresent = false;
        _ = ctx;
        return info;
    }

    private static bool? ParseProfileState(string text, string[] markers)
    {
        foreach (var marker in markers)
        {
            var index = text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (index < 0) continue;
            var slice = text.Substring(index, Math.Min(600, text.Length - index));
            var match = Regex.Match(slice, @"(State|状态)\s*(ON|OFF|启用|禁用)", RegexOptions.IgnoreCase);
            if (match.Success)
            {
                return match.Groups[2].Value.ToUpperInvariant() is "ON" || match.Groups[2].Value is "启用";
            }
        }

        return null;
    }

    private static string OnOff(bool? value) => value switch
    {
        true => "启用",
        false => "关闭",
        _ => "未知"
    };

    private static string? DetectThirdPartySecurity()
    {
        string[] names =
        [
            "360tray", "ZhuDongFangYu", "360Safe", "QHSafeTray", "HipsTray", "HipsDaemon", "usysdiag",
            "kxetray", "kavfs", "avp", "avpui", "egui", "ekrn", "mcshield", "ccSvcHst",
            "QQPCTray", "QQPCRTP", "BaiduSdTray", "huorong", "sylink"
        ];

        try
        {
            var found = new List<string>();
            foreach (var name in names)
            {
                try
                {
                    var processes = Process.GetProcessesByName(name);
                    if (processes.Length > 0)
                    {
                        found.Add(name);
                        foreach (var p in processes) p.Dispose();
                    }
                }
                catch
                {
                    // 单个进程枚举失败不影响整体
                }
            }

            return found.Count == 0 ? null : string.Join(", ", found.Distinct());
        }
        catch
        {
            return null;
        }
    }
}
