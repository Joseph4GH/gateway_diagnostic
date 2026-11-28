using System.Net;
using System.Net.Sockets;

namespace Gateway.Diagnostics.Interop;

/// <summary>
/// 参考时间获取。时钟偏差 &gt;300s 时 TLS 必失败，表现为「网络正常但连不上」，极易误判，必须单独测。
/// 先试 SNTP（UDP 123，可能被封），再退 HTTP Date 头。
/// </summary>
internal static class TimeReference
{
    private static readonly string[] NtpHosts = ["time.windows.com", "pool.ntp.org", "ntp.aliyun.com"];
    private static readonly string[] HttpHosts = ["https://www.bing.com/", "https://www.microsoft.com/"];

    /// <summary>返回 (偏差秒数, 来源)；失败返回 (null, 原因)。</summary>
    public static async Task<(double? skewSeconds, string source)> GetSkewAsync(TimeSpan timeout, CancellationToken ct)
    {
        foreach (var host in NtpHosts)
        {
            try
            {
                var remote = await SntpAsync(host, timeout, ct).ConfigureAwait(false);
                if (remote.HasValue)
                {
                    return ((remote.Value - DateTimeOffset.UtcNow).TotalSeconds, "sntp:" + host);
                }
            }
            catch
            {
                // 继续试下一个
            }
        }

        foreach (var url in HttpHosts)
        {
            try
            {
                var remote = await HttpDateAsync(url, timeout, ct).ConfigureAwait(false);
                if (remote.HasValue)
                {
                    return ((remote.Value - DateTimeOffset.UtcNow).TotalSeconds, "http:" + new Uri(url).Host);
                }
            }
            catch
            {
                // 继续试下一个
            }
        }

        return (null, "无法获取参考时间（SNTP/HTTP 均不可用，可能被网络策略阻断）");
    }

    private static async Task<DateTimeOffset?> SntpAsync(string host, TimeSpan timeout, CancellationToken ct)
    {
        using var udp = new UdpClient();
        udp.Client.ReceiveTimeout = (int)timeout.TotalMilliseconds;
        var request = new byte[48];
        request[0] = 0x1B; // LI=0, VN=3, Mode=3(client)

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);

        var addresses = await Dns.GetHostAddressesAsync(host, cts.Token).ConfigureAwait(false);
        var address = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                      ?? addresses.FirstOrDefault();
        if (address is null) return null;

        await udp.SendAsync(request, new IPEndPoint(address, 123), cts.Token).ConfigureAwait(false);
        var response = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
        var data = response.Buffer;
        if (data.Length < 48) return null;

        var seconds = ((ulong)data[40] << 24) | ((ulong)data[41] << 16) | ((ulong)data[42] << 8) | data[43];
        var fraction = ((ulong)data[44] << 24) | ((ulong)data[45] << 16) | ((ulong)data[46] << 8) | data[47];
        if (seconds == 0) return null;

        var unixSeconds = (double)seconds - 2208988800d + fraction / 4294967296d;
        return DateTimeOffset.FromUnixTimeMilliseconds((long)(unixSeconds * 1000));
    }

    private static async Task<DateTimeOffset?> HttpDateAsync(string url, TimeSpan timeout, CancellationToken ct)
    {
        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var http = new HttpClient(handler) { Timeout = timeout };
        using var request = new HttpRequestMessage(HttpMethod.Head, url);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token)
            .ConfigureAwait(false);
        return response.Headers.Date;
    }
}
