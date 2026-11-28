using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Microsoft.Win32;

namespace Gateway.Diagnostics.Probes;

/// <summary>BLE 适配器 + 无线电状态。不主动扫描设备（会干扰正在进行的连接并占用 radio）。</summary>
public sealed class BleProbe : ProbeBase
{
    public override string Id => "probe.ble";
    public override string Category => "device";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(8);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var hasStack = ServiceExists("BTHPORT");
        var hasLeDriver = ServiceExists("BthLEEnum") || ServiceExists("BthA2dp") && ServiceExists("BthLEEnum");
        var radios = CountRadioSubkeys();

        var key = hasLeDriver ? "ok" : hasStack ? "off" : "unsupported";
        var evidence = $"蓝牙协议栈={(hasStack ? "存在" : "缺失")}｜BLE 驱动={(hasLeDriver ? "存在" : "缺失")}｜已知无线电={radios}";

        var outcome = key switch
        {
            "ok" when radios == 0 => Outcome.Warn("dev.ble",
                evidence + "｜未发现已配对的蓝牙无线电，可能被硬件开关/Fn 键/N 模式关闭",
                advice: "确认蓝牙已开启；若设备无蓝牙模块，请改用串口模式采集", key: "off", scope: tag),
            "ok" => Outcome.Pass("dev.ble", evidence, key: "ok", scope: tag),
            "off" => Outcome.Warn("dev.ble", evidence + "｜缺少 BLE 驱动（可能是 USB 蓝牙适配器不支持 BLE 4.0+）",
                advice: "换支持 BLE 4.0 以上的适配器，或改用串口模式", key: "off", scope: tag),
            _ => Outcome.Fail("dev.ble", evidence + "｜系统不具备 BLE 能力",
                advice: "当前机器不支持 BLE 采集；请改用串口模式，或加装 BLE 适配器",
                blocker: ctx.Options.BleMode, key: "unsupported", scope: tag)
        };

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>([outcome]);
    }

    private static bool ServiceExists(string name)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
            return key is not null;
        }
        catch
        {
            return false;
        }
    }

    private static int CountRadioSubkeys()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Radios");
            return key?.SubKeyCount ?? 0;
        }
        catch
        {
            return 0;
        }
    }
}

/// <summary>是否运行在虚拟机 / RDP 会话（这两类环境对串口透传与 BLE 的支持都有坑）。</summary>
public sealed class VirtualizationProbe : ProbeBase
{
    public override string Id => "probe.virtual_session";
    public override string Category => "device";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(5);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var isRdp = HostIdentity.IsRemoteSession;
        var vm = DetectVirtualMachine();

        var key = isRdp ? "rdp" : vm is not null ? "vm" : "none";
        var evidence = $"RDP 会话={(isRdp ? "是" : "否")}｜虚拟机={(vm ?? "否")}｜会话 ID={ctx.SessionId}";

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>(
        [
            key == "none"
                ? Outcome.Pass("dev.virtual_session", evidence, key: key, scope: tag)
                : Outcome.Warn("dev.virtual_session", evidence,
                    advice: "虚拟机/RDP 环境下 USB 串口透传与 BLE 都不可靠（BLE 在 RDP 会话里基本不可用）；网关应部署在物理机本地会话",
                    key: key, scope: tag)
        ]);
    }

    private static string? DetectVirtualMachine()
    {
        try
        {
            using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
            var manufacturer = (bios?.GetValue("SystemManufacturer") as string ?? "").ToLowerInvariant();
            var product = (bios?.GetValue("SystemProductName") as string ?? "").ToLowerInvariant();

            (string marker, string name)[] signatures =
            [
                ("vmware", "VMware"),
                ("virtualbox", "VirtualBox"),
                ("innotek", "VirtualBox"),
                ("qemu", "QEMU"),
                ("xen", "Xen"),
                ("hyper-v", "Hyper-V"),
                ("virtual machine", "Hyper-V"),
                ("parallels", "Parallels"),
                ("bochs", "Bochs"),
                ("kvm", "KVM")
            ];

            foreach (var (marker, name) in signatures)
            {
                if (manufacturer.Contains(marker) || product.Contains(marker)) return name;
            }
        }
        catch
        {
            // ignore
        }

        return null;
    }
}
