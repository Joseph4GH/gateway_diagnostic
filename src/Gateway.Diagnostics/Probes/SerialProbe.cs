using System.Diagnostics;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Microsoft.Win32;

namespace Gateway.Diagnostics.Probes;

internal sealed record SerialDevice(
    string PortName,
    string? Vid,
    string? Pid,
    string? Service,
    string? FriendlyName)
{
    public string ChipVendor => (Service ?? "").ToLowerInvariant() switch
    {
        "ch341ser" or "ch341par" or "wch" => "CH340",
        "ftdibus" or "ftser2k" or "ftdipo" or "ftdibus" => "FTDI",
        "silabser" or "siusbx" or "silabser2" => "CP210x",
        "usbser" or "cdc" => "原生 CDC",
        _ => "未知"
    };
}

/// <summary>设备接口：串口枚举/VID-PID 命中/打开耗时/芯片类型 + USB 选择性挂起。</summary>
public sealed class SerialProbe : ProbeBase
{
    public override string Id => "probe.serial";
    public override string Category => "device";
    public override ProbeGroup Group => ProbeGroup.QuickLocal;
    public override TimeSpan Timeout => TimeSpan.FromSeconds(15);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var options = ctx.Options;
        var devices = EnumerateSerialDevices();
        var outcomes = new List<ProbeOutcome>();

        var vidSet = options.ExpectedSerialVids.Where(v => v.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var pidSet = options.ExpectedSerialPids.Where(v => v.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);

        var hasFilter = vidSet.Count > 0 || pidSet.Count > 0;
        var matched = devices.Where(d =>
            (d.Vid is not null && vidSet.Contains(d.Vid)) || (d.Pid is not null && pidSet.Contains(d.Pid))).ToArray();

        var matchKey = devices.Count == 0 ? "none" : matched.Length > 0 ? "hit" : "serial_not_match";
        var deviceList = string.Join("; ", devices.Select(d =>
            $"{d.PortName} {(d.Vid is null ? "" : $"VID_{d.Vid} PID_{d.Pid}")} [{d.ChipVendor}]"));

        outcomes.Add(matchKey switch
        {
            "hit" => Outcome.Pass("dev.serial_match",
                $"命中探测器串口 {matched.Length} 个：{string.Join("; ", matched.Select(m => m.PortName))}｜全部串口：{deviceList}",
                value: matched.Length, unit: "port", key: matchKey, scope: tag),
            "serial_not_match" when hasFilter => Outcome.Warn("dev.serial_match",
                $"有 {devices.Count} 个串口但未命中期望 VID/PID（期望 VID={string.Join(",", vidSet)} PID={string.Join(",", pidSet)}）：{deviceList}",
                advice: "确认探测器是否插好、驱动是否装对（CH340 常被识别成未知设备）；用设备管理器核对硬件 ID",
                value: devices.Count, unit: "port", key: matchKey, scope: tag),
            "serial_not_match" => Outcome.Warn("dev.serial_match",
                $"检测到 {devices.Count} 个串口，但未配置期望 VID/PID：{deviceList}",
                advice: "用 --vid/--pid 指定探测器硬件 ID 后重启体检，可准确判断设备是否在位",
                value: devices.Count, unit: "port", key: matchKey, scope: tag),
            _ => Outcome.Warn("dev.serial_match", "未检测到任何串口设备",
                advice: "检查 USB 线/供电与驱动；BLE 模式可忽略此项", key: matchKey, scope: tag)
        });

        var target = matched.FirstOrDefault() ?? devices.FirstOrDefault();
        if (target is null)
        {
            outcomes.Add(Outcome.Skip("dev.serial_open_ms", "无串口可测", tag));
            outcomes.Add(Outcome.Skip("dev.serial_chip", "无串口可测", tag));
        }
        else
        {
            var (ms, error) = MeasureOpen(target.PortName);
            outcomes.Add(ms switch
            {
                null => Outcome.Warn("dev.serial_open_ms", $"{target.PortName} 打开失败：{error}",
                    advice: "端口被其他程序占用（双实例/串口助手）或驱动异常；先关掉占用程序再试",
                    key: "failed", scope: tag),
                <= 300 => Outcome.Pass("dev.serial_open_ms", $"{target.PortName} 打开耗时 {ms} ms",
                    value: ms, unit: "ms", scope: tag),
                _ => Outcome.Warn("dev.serial_open_ms", $"{target.PortName} 打开耗时 {ms} ms（>300ms）",
                    advice: "打开慢通常是驱动/USB 挂起导致，后续容易出现「用一段时间掉线」",
                    value: ms, unit: "ms", scope: tag)
            });

            var chip = target.ChipVendor;
            outcomes.Add(chip == "CH340"
                ? Outcome.Warn("dev.serial_chip", $"{target.PortName} 使用 CH340（{target.Service}）",
                    advice: "CH340 在部分机器上与 USB 选择性挂起/电源管理冲突，表现为掉线需重插；优先用 FTDI/CP210x 或关闭选择性挂起",
                    key: "ch340", scope: tag)
                : Outcome.Pass("dev.serial_chip", $"{target.PortName} 芯片：{chip}（{target.Service}）",
                    key: chip switch { "FTDI" => "ftdi", "CP210x" => "cp210x", "原生 CDC" => "native", _ => "unknown" },
                    scope: tag));
        }

        outcomes.Add(CheckUsbSelectiveSuspend(target, tag));
        return Task.FromResult<IReadOnlyList<ProbeOutcome>>(outcomes);
    }

    private static ProbeOutcome CheckUsbSelectiveSuspend(SerialDevice? target, string tag)
    {
        // 设备级：EnhancedPowerManagementEnabled=1 表示允许挂起该设备
        bool? deviceSuspend = null;
        if (target?.Vid is not null && target.Pid is not null)
        {
            try
            {
                var path = $@"SYSTEM\CurrentControlSet\Enum\USB\VID_{target.Vid}&PID_{target.Pid}";
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key is not null)
                {
                    foreach (var instance in key.GetSubKeyNames())
                    {
                        using var ik = key.OpenSubKey(instance + @"\Device Parameters");
                        if (ik?.GetValue("EnhancedPowerManagementEnabled") is int v)
                        {
                            deviceSuspend = v == 1;
                            break;
                        }
                    }
                }
            }
            catch
            {
                // ignore
            }
        }

        // 全局：电源计划里的 USB 选择性挂起（0x1 = 启用）
        bool? globalSuspend = null;
        try
        {
            var result = ProcessRunner.Run("powercfg.exe",
                ["/q", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"],
                TimeSpan.FromSeconds(12));
            if (result.Ok)
            {
                var match = System.Text.RegularExpressions.Regex.Match(result.StdOut,
                    @"(Current AC Power Setting Index|当前交流电源设置索引)\s*[:：]\s*0x([0-9a-fA-F]+)");
                if (match.Success && int.TryParse(match.Groups[2].Value, System.Globalization.NumberStyles.HexNumber, null, out var value))
                {
                    globalSuspend = value != 0;
                }
            }
        }
        catch
        {
            // ignore
        }

        var enabled = deviceSuspend == true || globalSuspend == true;
        var deviceText = deviceSuspend switch
        {
            true => "允许挂起",
            false => "已禁用",
            _ => "未知"
        };
        var globalText = globalSuspend switch
        {
            true => "启用",
            false => "禁用",
            _ => "未知"
        };
        var evidence = $"设备级={deviceText}｜全局={globalText}";

        return enabled
            ? Outcome.Warn("dev.usb_suspend", evidence,
                advice: "USB 选择性挂起会在一段时间无数据后挂起串口，导致掉线需重插；在电源选项→USB 设置中禁用",
                fix: @"powercfg /setacvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0 && powercfg /setactive SCHEME_CURRENT",
                key: "enabled", scope: tag)
            : Outcome.Pass("dev.usb_suspend", evidence, key: "disabled", scope: tag);
    }

    private static (long? ms, string? error) MeasureOpen(string portName)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var path = @"\\.\" + portName;
            using var handle = NativeMethods.CreateFile(path,
                NativeMethods.GENERIC_READ | NativeMethods.GENERIC_WRITE,
                0, IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);
            sw.Stop();
            if (handle.IsInvalid)
            {
                var code = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                return (null, code switch
                {
                    5 => "拒绝访问（端口被其他程序占用）",
                    2 => "端口不存在",
                    _ => $"Win32 错误 {code}"
                });
            }

            return (sw.ElapsedMilliseconds, null);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (null, ex.Message);
        }
    }

    private static List<SerialDevice> EnumerateSerialDevices()
    {
        var result = new Dictionary<string, SerialDevice>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var usb = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USB");
            if (usb is not null)
            {
                foreach (var vidPid in usb.GetSubKeyNames())
                {
                    if (!vidPid.StartsWith("VID_", StringComparison.OrdinalIgnoreCase)) continue;
                    var parts = vidPid.Split('&');
                    var vid = parts[0].Replace("VID_", "", StringComparison.OrdinalIgnoreCase);
                    var pid = parts.Length > 1 ? parts[1].Replace("PID_", "", StringComparison.OrdinalIgnoreCase) : null;

                    using var key = usb.OpenSubKey(vidPid);
                    if (key is null) continue;

                    foreach (var instance in key.GetSubKeyNames())
                    {
                        using var ik = key.OpenSubKey(instance);
                        if (ik is null) continue;

                        using var dp = ik.OpenSubKey("Device Parameters");
                        var port = dp?.GetValue("PortName") as string;
                        if (string.IsNullOrWhiteSpace(port)) continue;

                        var service = ik.GetValue("Service") as string;
                        var friendly = ik.GetValue("FriendlyName") as string ?? ik.GetValue("DeviceDesc") as string;

                        result[port] = new SerialDevice(port, vid, pid, service, friendly);
                    }
                }
            }
        }
        catch
        {
            // 注册表不可读时退回 SERIALCOMM
        }

        try
        {
            using var comm = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DEVICEMAP\SERIALCOMM");
            if (comm is not null)
            {
                foreach (var name in comm.GetValueNames())
                {
                    var port = comm.GetValue(name) as string;
                    if (string.IsNullOrWhiteSpace(port) || result.ContainsKey(port)) continue;
                    result[port] = new SerialDevice(port, null, null, "builtin", name);
                }
            }
        }
        catch
        {
            // ignore
        }

        return result.Values.OrderBy(d => d.PortName, StringComparer.OrdinalIgnoreCase).ToList();
    }
}
