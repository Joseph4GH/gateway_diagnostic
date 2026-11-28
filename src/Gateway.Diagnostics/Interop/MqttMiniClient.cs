using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Gateway.Diagnostics.Interop;

/// <summary>
/// 极简 MQTT 3.1.1 客户端：仅为分层诊断链服务（CONNECT→CONNACK→PUBLISH/PUBACK、PINGREQ/PINGRESP）。
/// 不引入 MQTTnet 依赖，避免发布/裁剪问题，也便于把每一层的耗时单独拿出来。
/// </summary>
internal sealed class MqttMiniClient : IDisposable
{
    private readonly TcpClient _tcp;
    private readonly Stream _stream;
    private ushort _packetId;

    public long TcpMs { get; private set; }
    public long TlsMs { get; private set; }
    public bool TlsUsed { get; private set; }
    public SslPolicyErrors TlsErrors { get; private set; } = SslPolicyErrors.None;
    public string? CertificateError { get; private set; }
    public string? TlsProtocol { get; private set; }
    public byte ConnAckCode { get; private set; } = 0xFF;
    public string ConnAckText { get; private set; } = "未收到 CONNACK";

    private MqttMiniClient(TcpClient tcp, Stream stream)
    {
        _tcp = tcp;
        _stream = stream;
    }

    public static async Task<MqttMiniClient> ConnectAsync(string host, int port, bool useTls, string clientId,
        string? user, string? password, TimeSpan timeout, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var token = cts.Token;

        var tcp = new TcpClient { NoDelay = true };
        var sw = Stopwatch.StartNew();
        await tcp.ConnectAsync(host, port, token).ConfigureAwait(false);
        sw.Stop();

        Stream stream = tcp.GetStream();
        MqttMiniClient client;

        if (useTls)
        {
            var capturedErrors = SslPolicyErrors.None;
            var ssl = new SslStream(stream, false, (_, _, _, errors) =>
            {
                // 诊断目的：接受证书但记录错误 —— TLS 失败原因本身就是结论（时钟偏差/中间人）
                capturedErrors = errors;
                return true;
            });
            var tlsSw = Stopwatch.StartNew();
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.None,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, token).ConfigureAwait(false);
            tlsSw.Stop();

            client = new MqttMiniClient(tcp, ssl)
            {
                TcpMs = sw.ElapsedMilliseconds,
                TlsMs = tlsSw.ElapsedMilliseconds,
                TlsUsed = true,
                TlsProtocol = ssl.SslProtocol.ToString(),
                TlsErrors = capturedErrors,
                CertificateError = DescribeTlsErrors(capturedErrors)
            };
        }
        else
        {
            client = new MqttMiniClient(tcp, stream) { TcpMs = sw.ElapsedMilliseconds, TlsUsed = false };
        }

        try
        {
            await client.SendConnectAsync(clientId, user, password, token).ConfigureAwait(false);
            var (header, body) = await client.ReadPacketAsync(token).ConfigureAwait(false);
            if ((header >> 4) != 2)
            {
                // 端口上跑的不是 MQTT：最常见是 HTTPS/HTTP 服务或中间设备接管了连接
                client.ConnAckCode = 0xFE;
                client.ConnAckText = header is >= 0x20 and < 0x7F
                    ? $"端口上应答的不是 MQTT（收到 ASCII 0x{header:X2} '{(char)header}'，疑似 HTTP/其他服务或端口配错）"
                    : $"期望 CONNACK，收到报文类型 0x{header >> 4:X1}（可能不是 MQTT 端口）";
                return client;
            }

            client.ConnAckCode = body.Length >= 2 ? body[1] : (byte)0xFF;
            client.ConnAckText = ConnAckTextOf(client.ConnAckCode);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static string? DescribeTlsErrors(SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None) return null;
        var parts = new List<string>();
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors)) parts.Add("证书链校验失败");
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)) parts.Add("证书域名不匹配");
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable)) parts.Add("服务器未提供证书");
        return string.Join(" / ", parts);
    }

    private static string ConnAckTextOf(byte code) => code switch
    {
        0 => "连接已接受",
        1 => "拒绝：协议版本不支持",
        2 => "拒绝：ClientID 不合法",
        3 => "拒绝：服务不可用",
        4 => "拒绝：用户名或密码错误",
        5 => "拒绝：未授权（设备未在白名单/被顶号）",
        _ => $"未知返回码 {code}"
    };

    private async Task SendConnectAsync(string clientId, string? user, string? password, CancellationToken ct)
    {
        var payload = new List<byte>();
        WriteString(payload, clientId);

        byte flags = 0x02; // clean session
        if (!string.IsNullOrEmpty(user))
        {
            flags |= 0x80;
            WriteString(payload, user);
            if (!string.IsNullOrEmpty(password))
            {
                flags |= 0x40;
                WriteString(payload, password);
            }
        }

        var body = new List<byte>();
        WriteString(body, "MQTT");
        body.Add(0x04);            // protocol level 3.1.1
        body.Add(flags);
        body.Add(0x00); body.Add(0x3C); // keepalive 60s
        body.AddRange(payload);

        await WritePacketAsync(0x10, body, ct).ConfigureAwait(false);
    }

    /// <summary>发送 PINGREQ 并等待 PINGRESP，返回往返毫秒。</summary>
    public async Task<double> PingRttAsync(TimeSpan timeout, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var sw = Stopwatch.StartNew();
        await WritePacketAsync(0xC0, [], cts.Token).ConfigureAwait(false);
        await WaitForPacketTypeAsync(13, cts.Token).ConfigureAwait(false);
        sw.Stop();
        return sw.Elapsed.TotalMilliseconds;
    }

    /// <summary>QoS1 发布并等 PUBACK，返回往返毫秒（可验证主题 ACL/限流）。</summary>
    public async Task<double> PublishQos1Async(string topic, ReadOnlyMemory<byte> payload, TimeSpan timeout,
        CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        var id = ++_packetId;
        var body = new List<byte>();
        WriteString(body, topic);
        body.Add((byte)(id >> 8));
        body.Add((byte)(id & 0xFF));
        body.AddRange(payload.ToArray());

        var sw = Stopwatch.StartNew();
        await WritePacketAsync(0x32, body, cts.Token).ConfigureAwait(false);
        await WaitForPacketTypeAsync(4, cts.Token).ConfigureAwait(false);
        sw.Stop();
        return sw.Elapsed.TotalMilliseconds;
    }

    private async Task WaitForPacketTypeAsync(byte expected, CancellationToken ct)
    {
        for (var i = 0; i < 4; i++)
        {
            var (header, body) = await ReadPacketAsync(ct).ConfigureAwait(false);
            if ((header >> 4) == expected) return;
            // 其余报文（如 PUBLISH 下行）忽略但必须继续读，否则会错位
            _ = body.Length;
        }

        throw new IOException($"等待报文类型 {expected} 超时/未收到");
    }

    private async Task WritePacketAsync(byte header, List<byte> body, CancellationToken ct)
    {
        var buffer = new List<byte>(body.Count + 5) { header };
        var remaining = body.Count;
        do
        {
            var digit = (byte)(remaining % 128);
            remaining /= 128;
            if (remaining > 0) digit |= 0x80;
            buffer.Add(digit);
        } while (remaining > 0);

        buffer.AddRange(body);
        await _stream.WriteAsync(buffer.ToArray(), ct).ConfigureAwait(false);
        await _stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private async Task<(byte header, byte[] body)> ReadPacketAsync(CancellationToken ct)
    {
        var head = new byte[1];
        await _stream.ReadExactlyAsync(head, ct).ConfigureAwait(false);

        var multiplier = 1;
        var length = 0;
        for (var i = 0; i < 4; i++)
        {
            var b = new byte[1];
            await _stream.ReadExactlyAsync(b, ct).ConfigureAwait(false);
            length += (b[0] & 0x7F) * multiplier;
            if ((b[0] & 0x80) == 0) break;
            multiplier *= 128;
        }

        var body = new byte[length];
        if (length > 0) await _stream.ReadExactlyAsync(body, ct).ConfigureAwait(false);
        return (head[0], body);
    }

    private static void WriteString(List<byte> target, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        target.Add((byte)(bytes.Length >> 8));
        target.Add((byte)(bytes.Length & 0xFF));
        target.AddRange(bytes);
    }

    public void Dispose()
    {
        try { _stream.Dispose(); } catch { }
        try { _tcp.Dispose(); } catch { }
    }
}
