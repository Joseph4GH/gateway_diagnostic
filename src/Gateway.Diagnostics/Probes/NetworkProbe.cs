using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Microsoft.Win32;

namespace Gateway.Diagnostics.Probes;

/// <summary>
/// 网络核心：分层诊断链（DNS → TCP → TLS → CONNACK → PUBACK）+ 多端口可达矩阵。
/// 铁律：不用 ICMP 判连通（企业网普遍屏蔽），一律 TCP 连业务端口；端口必须并行 + 短超时。
/// </summary>
public sealed class NetworkProbe : ProbeBase
{
    public override string Id => "probe.network";
    public override string Category => "network";
    public override ProbeGroup Group => ProbeGroup.NetworkSensitive;
    public override TimeSpan Timeout => TimeSpan.FromSeconds(40);

    public override async Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var options = ctx.Options;
        var host = options.BrokerHost;
        var section = new NetworkSection();
        ctx.Bag["network.section"] = section;

        var outcomes = new List<ProbeOutcome>();

        if (string.IsNullOrWhiteSpace(host))
        {
            var reason = "未配置 broker 地址（--broker），网络链路未检测";
            outcomes.Add(Outcome.Skip("net.dns_ms", reason, tag));
            outcomes.Add(Outcome.Skip("net.port_matrix", reason, tag));
            outcomes.Add(Outcome.Skip("net.chain_stage", reason, tag));
            outcomes.Add(Outcome.Skip("net.mqtt_rtt_p95", reason, tag));
            outcomes.Add(Outcome.Skip("net.packet_loss", reason, tag));
            outcomes.Add(CheckProxy(tag));
            section.ChainConclusion = reason;
            return outcomes;
        }

        // ---- 1. DNS ----
        var dnsStage = new ChainStage { Stage = "dns" };
        var dnsSw = Stopwatch.StartNew();
        IPAddress[] addresses = [];
        try
        {
            using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            dnsCts.CancelAfter(TimeSpan.FromSeconds(4));
            addresses = await Dns.GetHostAddressesAsync(host, dnsCts.Token).ConfigureAwait(false);
            dnsSw.Stop();
            dnsStage.Ms = dnsSw.ElapsedMilliseconds;
            dnsStage.Status = "pass";
            dnsStage.Note = string.Join(", ", addresses.Take(3).Select(a => a.ToString()));
        }
        catch (Exception ex)
        {
            dnsSw.Stop();
            dnsStage.Ms = dnsSw.ElapsedMilliseconds;
            dnsStage.Status = "fail";
            dnsStage.Error = ex is OperationCanceledException ? "TimedOut" : ex.Message;
        }

        section.DiagnosticChain.Add(dnsStage);
        section.DnsMs = dnsStage.Ms;

        outcomes.Add(dnsStage.Status == "pass"
            ? Outcome.Pass("net.dns_ms", $"DNS 解析 {host} 用时 {dnsStage.Ms} ms → {dnsStage.Note}",
                value: dnsStage.Ms, unit: "ms", scope: tag)
            : Outcome.Fail("net.dns_ms", $"DNS 解析 {host} 失败：{dnsStage.Error}",
                advice: "域名拼错 / 内网 DNS 不解析 / hosts 被劫持。先 nslookup 确认，再检查 DNS 服务器与 hosts",
                key: "dns_fail", scope: tag));

        if (dnsStage.Status != "pass")
        {
            section.PortMatrix = options.BrokerPorts.Select(p => new PortRow
            {
                Port = p,
                Purpose = PurposeOf(p),
                Reachable = false,
                Error = "DNS 未解析"
            }).ToList();
            outcomes.Add(Outcome.Fail("net.port_matrix", "DNS 解析失败，端口均未探测",
                advice: "先修复 DNS 解析", blocker: true, key: "none", scope: tag));
            outcomes.Add(Outcome.Fail("net.chain_stage", "分层诊断：DNS 阶段失败", advice: "先修复 DNS",
                blocker: true, key: "dns", scope: tag));
            outcomes.Add(Outcome.Skip("net.mqtt_rtt_p95", "DNS 失败，未建立连接", tag));
            outcomes.Add(Outcome.Skip("net.packet_loss", "DNS 失败，未采样", tag));
            outcomes.Add(CheckProxy(tag));
            section.ChainConclusion = "DNS 解析失败 —— 域名/内网 DNS/hosts 问题";
            return outcomes;
        }

        // ---- 2. 端口矩阵（并行 + 单端口 3s 超时）----
        var portTasks = options.BrokerPorts
            .Select(p => ProbePortAsync(host, p, p != options.MqttPlaintextPort, TimeSpan.FromSeconds(3), ct))
            .ToArray();
        var portResults = await Task.WhenAll(portTasks).ConfigureAwait(false);

        section.PortMatrix = portResults.Select(r => new PortRow
        {
            Port = r.Port,
            Purpose = PurposeOf(r.Port),
            Reachable = r.TcpOk,
            Ms = r.TcpMs,
            Error = r.TcpError,
            Note = r.TcpOk
                ? (r.TlsOk ? $"TLS {r.TlsMs}ms" : r.TlsError is null ? "" : $"TCP 通，TLS 失败：{r.TlsError}")
                : ErrorHint(r.TcpError)
        }).ToList();

        foreach (var port in portResults)
        {
            outcomes.Add(new ProbeOutcome
            {
                ProbeId = $"net.port.{port.Port}",
                Status = port.TcpOk ? ProbeStatus.Pass : ProbeStatus.Fail,
                Value = port.TcpMs,
                Unit = "ms",
                Key = port.TcpOk ? "reachable" : "unreachable",
                Evidence = port.TcpOk
                    ? $"{port.Port} 可达（{port.TcpMs}ms）{(port.TlsOk ? $"，TLS 握手 {port.TlsMs}ms" : "")}"
                    : $"{port.Port} 不可达：{port.TcpError}",
                Scope = tag
            });
        }

        var reachable = portResults.Where(r => r.TcpOk).Select(r => r.Port).ToArray();
        var plaintextPort = options.MqttPlaintextPort;
        var matrixKey = reachable.Length == 0
            ? "none"
            : reachable.All(p => p == plaintextPort) ? "only_plaintext" : "at_least_one";

        outcomes.Add(matrixKey switch
        {
            "at_least_one" => Outcome.Pass("net.port_matrix",
                $"可用端口：{string.Join(", ", reachable)}（优先推荐 {(reachable.Contains(8883) ? "8883 MQTT/TLS" : reachable[0].ToString())}）",
                key: matrixKey, scope: tag),
            "only_plaintext" => Outcome.Warn("net.port_matrix",
                $"只有明文 1883 可用（8883/443 不可达）",
                advice: "明文端口在多数企业网被封，且不安全；确认是否被策略封锁，优先改用 8883",
                key: matrixKey, scope: tag),
            _ => Outcome.Fail("net.port_matrix",
                $"全部端口不可达：{string.Join(", ", portResults.Select(p => $"{p.Port}={p.TcpError}"))}",
                advice: "出站防火墙/运营商封端口/broker 未监听。先在本机用 telnet 复测，再查防火墙出站规则",
                blocker: true, key: matrixKey, scope: tag)
        });

        // ---- 3. 分层诊断链 ----
        var primary = reachable.Contains(8883) ? 8883
            : reachable.Contains(443) ? 443
            : reachable.FirstOrDefault();

        string? rttP95 = null;
        double? rttValue = null;

        if (primary == 0)
        {
            section.DiagnosticChain.Add(new ChainStage { Stage = "tcp", Status = "fail", Error = "所有端口不可达" });
            section.ChainConclusion = "卡在 TCP —— 被防火墙/运营商静默丢弃（最常见），或 broker 未监听";
            outcomes.Add(Outcome.Fail("net.chain_stage", "分层诊断：DNS ✅ → TCP ⛔",
                advice: "TCP 连不上说明还没到 TLS 阶段；先确认出站规则与 broker 端口",
                blocker: true, key: "tcp", scope: tag));
            outcomes.Add(Outcome.Skip("net.mqtt_rtt_p95", "TCP 不可达，未测 RTT", tag));
            outcomes.Add(Outcome.Skip("net.packet_loss", "TCP 不可达，未采样", tag));
            outcomes.Add(CheckProxy(tag));
            return outcomes;
        }

        var tcpStage = new ChainStage
        {
            Stage = "tcp",
            Status = "pass",
            Ms = portResults.First(p => p.Port == primary).TcpMs
        };
        section.DiagnosticChain.Add(tcpStage);

        var useTls = primary != plaintextPort;
        MqttMiniClient? client = null;
        string chainKey = "connect_fail";
        var tlsStage = new ChainStage { Stage = "tls", Status = useTls ? "pending" : "skipped" };
        var connackStage = new ChainStage { Stage = "connack", Status = "skipped" };
        var publishStage = new ChainStage { Stage = "publish", Status = "skipped" };

        try
        {
            client = await MqttMiniClient.ConnectAsync(host, primary, useTls,
                "gwdiag-" + Guid.NewGuid().ToString("N")[..10], ctx.Options.MqttUserName, ctx.Options.MqttPassword,
                TimeSpan.FromSeconds(6), ct).ConfigureAwait(false);

            if (useTls)
            {
                tlsStage.Ms = client.TlsMs;
                var certProblem = client.CertificateError;
                tlsStage.Status = certProblem is null ? "pass" : "warn";
                tlsStage.Error = certProblem;
                tlsStage.Note = certProblem is null
                    ? client.TlsProtocol
                    : "证书链校验失败：若系统时间偏差 >5 分钟必然出现，其次是企业网中间人证书/TLS 版本不匹配";
                section.DiagnosticChain.Add(tlsStage);
            }

            connackStage.Status = client.ConnAckCode == 0 ? "pass" : "warn";
            connackStage.Error = client.ConnAckCode switch
            {
                0 => null,
                >= 1 and <= 5 => $"返回码 {client.ConnAckCode}：{client.ConnAckText}",
                _ => client.ConnAckText // 非 MQTT 应答，文本里已给出解释
            };
            connackStage.Note = client.ConnAckText;
            section.DiagnosticChain.Add(connackStage);
            chainKey = client.ConnAckCode == 0 ? "ok" : "auth";

            if (client.ConnAckCode == 0)
            {
                try
                {
                    var pubSw = Stopwatch.StartNew();
                    await client.PublishQos1Async("gw/diag/ping", Encoding.UTF8.GetBytes("check"),
                        TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
                    pubSw.Stop();
                    publishStage.Status = "pass";
                    publishStage.Ms = pubSw.ElapsedMilliseconds;
                }
                catch (Exception ex)
                {
                    publishStage.Status = "warn";
                    publishStage.Error = ex is OperationCanceledException ? "TimedOut" : ex.Message;
                    publishStage.Note = "CONNECT 成功但 PUBACK 未返回：主题 ACL 只读 / 配额超限 / broker 限流";
                }

                section.DiagnosticChain.Add(publishStage);
            }

            // RTT p95（PINGREQ/PINGRESP）
            if (client.ConnAckCode == 0)
            {
                var samples = new List<double>();
                var count = ctx.Options.Mode == CheckMode.Deep ? 10 : 5;
                for (var i = 0; i < count; i++)
                {
                    try
                    {
                        samples.Add(await client.PingRttAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false));
                    }
                    catch
                    {
                        break;
                    }
                }

                if (samples.Count >= 3)
                {
                    samples.Sort();
                    var index = Math.Clamp((int)Math.Ceiling(samples.Count * 0.95) - 1, 0, samples.Count - 1);
                    rttValue = Math.Round(samples[index], 1);
                    section.RttP95Ms = rttValue;
                    rttP95 = $"MQTT RTT p95 = {rttValue} ms（{samples.Count} 次采样）";
                }
            }

            chainKey = connackStage.Status == "pass" ? "ok"
                : tlsStage.Status == "warn" ? "auth"
                : "auth";
        }
        catch (Exception ex)
        {
            var isTlsFailure = useTls && (ex is AuthenticationException
                || (ex.Message.Contains("SSL", StringComparison.OrdinalIgnoreCase)
                    || ex.Message.Contains("certificate", StringComparison.OrdinalIgnoreCase)));
            if (isTlsFailure)
            {
                tlsStage.Status = "fail";
                tlsStage.Error = ex.Message;
                tlsStage.Note = "TLS 握手失败：优先查系统时钟偏差、证书有效期、企业网中间人证书与 TLS 版本";
                section.DiagnosticChain.Add(tlsStage);
                chainKey = "tls_fail";
            }
            else
            {
                connackStage.Status = "fail";
                connackStage.Error = ex is OperationCanceledException ? "TimedOut" : ex.Message;
                connackStage.Note = "TCP/TLS 通了但 MQTT 没应答，broker 可能未监听该端口";
                section.DiagnosticChain.Add(connackStage);
                chainKey = "connect_fail";
            }
        }
        finally
        {
            client?.Dispose();
        }

        var chainPrefix = $"DNS ✅ {dnsStage.Ms}ms → TCP ✅ {tcpStage.Ms}ms";
        outcomes.Add(chainKey switch
        {
            "ok" => Outcome.Pass("net.chain_stage",
                chainPrefix + (useTls ? $" → TLS ✅ {tlsStage.Ms}ms" : " → TLS 跳过(明文)") + " → CONNACK ✅",
                key: "connack", scope: tag),
            "auth" => Outcome.Warn("net.chain_stage",
                chainPrefix + (useTls ? $" → TLS {(tlsStage.Status == "pass" ? "✅" : "⚠️")} → " : " → ") +
                $"CONNACK ⚠️（{connackStage.Error ?? "非零返回码"}）",
                advice: connackStage.Error is not null && connackStage.Error.Contains("不是 MQTT")
                    ? "端口通了但应答不是 MQTT：核对 broker 端口与协议（8883=TLS、1883=明文），或该端口被 HTTP/其他服务占用"
                    : "链路是通的，问题在认证/授权：核对用户名密码、设备白名单、ClientID 是否被顶号",
                key: "auth", scope: tag),
            "tls_fail" => Outcome.Warn("net.chain_stage",
                chainPrefix + $" → TLS ⛔（{tlsStage.Error}）",
                advice: "TLS 失败多半是系统时钟偏差 >5 分钟，或企业网替换了证书。先校时，再抓包看证书签发者",
                key: "tls", scope: tag),
            _ => Outcome.Fail("net.chain_stage",
                chainPrefix + $" → 卡在 MQTT CONNECT（{connackStage.Error}）",
                advice: "端口通但 MQTT 不应答：确认 broker 地址/端口、ClientID 是否被顶号、是否需要 TLS",
                blocker: true, key: "tcp", scope: tag)
        });

        outcomes.Add(rttValue.HasValue
            ? Outcome.Pass("net.mqtt_rtt_p95", rttP95!, value: rttValue, unit: "ms", scope: tag)
            : Outcome.Skip("net.mqtt_rtt_p95", "未能完成 PINGREQ/PINGRESP 采样", tag));

        // ---- 4. 丢包率（5 次 TCP 采样，不用 ICMP）----
        var loss = await SamplePacketLossAsync(host, primary, TimeSpan.FromSeconds(2), 5, ct).ConfigureAwait(false);
        section.PacketLossPercent = loss;
        outcomes.Add(loss is null
            ? Outcome.Skip("net.packet_loss", "丢包采样未完成", tag)
            : loss.Value >= 2
                ? Outcome.Warn("net.packet_loss", $"{loss:0.#}% 丢包（5 次 TCP 建连失败率）",
                    advice: "无线/弱网环境常见；持续 2% 以上会导致 MQTT 重连频繁、数据补传压力大",
                    value: loss, unit: "%", scope: tag)
                : Outcome.Pass("net.packet_loss", $"丢包率 {loss:0.#}%（5 次 TCP 采样）", value: loss, unit: "%", scope: tag));

        outcomes.Add(CheckProxy(tag));

        section.ChainConclusion = chainKey switch
        {
            "ok" => "链路完整：DNS → TCP → TLS → CONNACK 全部通过",
            "auth" => "链路到达 broker，但 CONNACK 非零 —— 认证/授权问题，不是网络不通",
            "tls_fail" => "卡在 TLS —— 时钟偏差/证书/中间人，不是「网络不通」",
            _ => "卡在 CONNECT —— 端口通但 MQTT 无应答"
        };

        return outcomes;
    }

    private static string PurposeOf(int port) => port switch
    {
        8883 => "MQTT over TLS（推荐）",
        443 => "MQTT over WSS（备选）",
        1883 => "MQTT 明文",
        _ => "自定义业务端口"
    };

    private static string ErrorHint(string? error) => error switch
    {
        "ConnectionRefused" => "端口通但服务没在监听（broker 挂了 / 端口配错）",
        "TimedOut" => "被静默丢弃（防火墙/运营商封锁）—— 最常见",
        "HostNotFound" => "DNS 层问题",
        "HostUnreachable" or "NetworkUnreachable" => "路由或本机网络栈问题",
        null => "",
        _ => "网络不可达"
    };

    private static async Task<PortProbeResult> ProbePortAsync(string host, int port, bool tls, TimeSpan timeout,
        CancellationToken ct)
    {
        var result = new PortProbeResult { Port = port };
        using var tcp = new TcpClient { NoDelay = true };
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var sw = Stopwatch.StartNew();

        try
        {
            await tcp.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            sw.Stop();
            result.TcpOk = true;
            result.TcpMs = sw.ElapsedMilliseconds;
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            result.TcpError = "TimedOut";
            result.TcpMs = sw.ElapsedMilliseconds;
            return result;
        }
        catch (SocketException ex)
        {
            sw.Stop();
            result.TcpError = ex.SocketErrorCode.ToString();
            result.TcpMs = sw.ElapsedMilliseconds;
            return result;
        }
        catch (Exception ex)
        {
            sw.Stop();
            result.TcpError = ex.GetType().Name;
            result.TcpMs = sw.ElapsedMilliseconds;
            return result;
        }

        if (!tls) return result;

        try
        {
            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            using var tlsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            tlsCts.CancelAfter(timeout);
            var tlsSw = Stopwatch.StartNew();
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.None,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, tlsCts.Token).ConfigureAwait(false);
            tlsSw.Stop();
            result.TlsOk = true;
            result.TlsMs = tlsSw.ElapsedMilliseconds;
        }
        catch (Exception ex)
        {
            result.TlsError = ex is OperationCanceledException ? "TimedOut" : ex.Message;
        }

        return result;
    }

    private static async Task<double?> SamplePacketLossAsync(string host, int port, TimeSpan timeout, int samples,
        CancellationToken ct)
    {
        var failed = 0;
        for (var i = 0; i < samples; i++)
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            try
            {
                await tcp.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            }
            catch
            {
                failed++;
            }
        }

        return Math.Round(failed * 100.0 / samples, 1);
    }

    private static ProbeOutcome CheckProxy(string tag)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            var enable = key?.GetValue("ProxyEnable") as int? ?? 0;
            var server = key?.GetValue("ProxyServer") as string;

            var winHttp = ProcessRunner.Run("netsh.exe", ["winhttp", "show", "proxy"], TimeSpan.FromSeconds(8));
            var winHttpText = winHttp.Ok ? winHttp.StdOut.Trim() : "";
            var winHttpConfigured = winHttpText.Contains("代理服务器", StringComparison.OrdinalIgnoreCase)
                                    || winHttpText.Contains("Proxy Server", StringComparison.OrdinalIgnoreCase);

            if (enable == 1 || winHttpConfigured)
            {
                return Outcome.Warn("net.proxy",
                    $"系统代理已启用：IE/用户级={enable}{(string.IsNullOrWhiteSpace(server) ? "" : $"（{server}）")}｜" +
                    $"WinHTTP={(winHttpConfigured ? "已配置" : "直连")}",
                    advice: "MQTTnet 默认不走系统代理，但透明/强制代理会让连接「能建但一直超时」。确认代理是否放行 MQTT 端口",
                    key: "enabled", scope: tag);
            }

            return Outcome.Pass("net.proxy", "未启用系统代理/WinHTTP 代理", key: "disabled", scope: tag);
        }
        catch (Exception ex)
        {
            return Outcome.Skip("net.proxy", $"代理配置读取失败：{ex.Message}", tag);
        }
    }

    private sealed class PortProbeResult
    {
        public int Port { get; set; }
        public bool TcpOk { get; set; }
        public long TcpMs { get; set; }
        public string? TcpError { get; set; }
        public bool TlsOk { get; set; }
        public long TlsMs { get; set; }
        public string? TlsError { get; set; }
    }
}

/// <summary>时钟偏差单独成项：>300s 时 TLS 必失败，且表现成「网络正常但连不上」，极易误判。</summary>
public sealed class ClockProbe : ProbeBase
{
    public override string Id => "probe.clock";
    public override string Category => "network";
    public override ProbeGroup Group => ProbeGroup.NetworkSensitive;
    public override TimeSpan Timeout => TimeSpan.FromSeconds(15);

    public override async Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var (skew, source) = await TimeReference.GetSkewAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
        var tag = Tag(ctx);

        if (!skew.HasValue)
        {
            return [Outcome.Skip("net.clock_skew", source, tag)];
        }

        var abs = Math.Abs(skew.Value);
        var evidence = $"本机时间偏差 {skew.Value:+0.0;-0.0;0} 秒（参考源：{source}）";
        if (ctx.Bag.TryGetValue("network.section", out var section) && section is NetworkSection net)
        {
            net.ClockSkewSeconds = Math.Round(skew.Value, 1);
        }

        return
        [
            abs > 300
                ? Outcome.Fail("net.clock_skew", evidence + "，超过 5 分钟",
                    advice: "时钟偏差 >5 分钟会导致 TLS 证书校验必然失败，表现为「网络正常但连不上」；先同步系统时间",
                    fix: "w32tm /resync /force", blocker: true, value: Math.Round(skew.Value, 1), unit: "s", scope: tag)
                : abs > 60
                    ? Outcome.Warn("net.clock_skew", evidence + "，超过 60 秒",
                        advice: "建议开启系统时间自动同步，避免证书校验与日志时序问题",
                        fix: "w32tm /resync /force", value: Math.Round(skew.Value, 1), unit: "s", scope: tag)
                    : Outcome.Pass("net.clock_skew", evidence, value: Math.Round(skew.Value, 1), unit: "s", scope: tag)
        ];
    }
}
