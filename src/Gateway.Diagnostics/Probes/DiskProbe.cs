using System.Runtime.InteropServices;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Microsoft.Win32.SafeHandles;

namespace Gateway.Diagnostics.Probes;

/// <summary>磁盘轻量项：剩余空间、目录类型、卷是否机械盘（服务侧也跑）。</summary>
public sealed class DiskProbe : ProbeBase
{
    public override string Id => "probe.disk";
    public override string Category => "disk";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(10);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var dir = ctx.Options.DataDirectory;
        var outcomes = new List<ProbeOutcome>();

        var free = ProbeUtil.GetFreeSpaceGb(dir);
        outcomes.Add(free.HasValue
            ? Outcome.Pass("disk.free_space", $"数据目录所在卷剩余 {free:0.##} GB", value: free, unit: "GB", scope: tag)
            : Outcome.Skip("disk.free_space", "无法读取卷剩余空间（盘符不可用或路径无效）", tag));

        var kind = ProbeUtil.ClassifyPath(dir);
        var pathKey = kind switch
        {
            PathKind.LocalFixed => "local_fixed",
            PathKind.Network => "network",
            PathKind.CloudSync => "cloud_sync",
            PathKind.Removable => "removable",
            PathKind.CdRom => "cdrom",
            _ => "unknown"
        };

        var pathEvidence = kind switch
        {
            PathKind.LocalFixed => $"数据目录在本地固定盘：{dir}",
            PathKind.Network => $"数据目录在网络盘/UNC：{dir}（SQLite 随机写延迟会爆炸，历史数据拉取会卡住）",
            PathKind.CloudSync => $"数据目录在云同步目录：{dir}（同步进程会锁文件并占用带宽）",
            PathKind.Removable => $"数据目录在可移动盘：{dir}",
            PathKind.CdRom => $"数据目录在光驱：{dir}",
            _ => $"无法判定数据目录类型：{dir}"
        };
        outcomes.Add(kind == PathKind.LocalFixed
            ? Outcome.Pass("disk.dir_location", pathEvidence, key: pathKey, scope: tag)
            : Outcome.Fail("disk.dir_location", pathEvidence,
                advice: "历史数据落盘必须用本地固定盘。网络盘/云同步/可移动盘会导致随机写延迟剧增，表现为「卡在 90%」",
                blocker: kind is PathKind.Network or PathKind.Removable,
                key: pathKey, scope: tag));

        var mechanical = VolumeInfo.IsMechanical(dir);
        var volumeKey = mechanical switch
        {
            null => "unknown",
            false => "ssd",
            true when IsSystemVolume(dir) => "hdd_system",
            true => "hdd_data"
        };
        var volumeEvidence = mechanical switch
        {
            null => "无法查询卷的随机访问特性（可能不是固定盘或权限不足）",
            false => "卷不报告寻道开销，判定为 SSD",
            true when IsSystemVolume(dir) => "系统盘为机械硬盘（HDD），系统更新/杀软扫描会显著拖慢网关 IO",
            true => "数据盘为机械硬盘（HDD），4K 随机写是短板"
        };
        outcomes.Add(Outcome.Pass("disk.volume_type", volumeEvidence, key: volumeKey, scope: tag));

        return Task.FromResult<IReadOnlyList<ProbeOutcome>>(outcomes);
    }

    private static bool IsSystemVolume(string path)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            var systemRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            return string.Equals(root, systemRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }
}

internal static class VolumeInfo
{
    private const uint FileFlagNoBuffering = 0x20000000;

    /// <summary>true=机械盘，false=SSD/闪存，null=无法判定。</summary>
    public static bool? IsMechanical(string path)
    {
        SafeFileHandle? handle = null;
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            if (string.IsNullOrEmpty(root)) return null;
            var volume = @"\\.\" + root.TrimEnd('\\');

            handle = NativeMethods.CreateFile(volume, 0,
                NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE,
                IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);
            if (handle.IsInvalid) return null;

            var query = new NativeMethods.STORAGE_PROPERTY_QUERY
            {
                PropertyId = NativeMethods.StorageDeviceSeekPenaltyProperty,
                QueryType = 0
            };
            var descriptor = new NativeMethods.DEVICE_SEEK_PENALTY_DESCRIPTOR();

            var ok = NativeMethods.DeviceIoControl(handle, NativeMethods.IOCTL_STORAGE_QUERY_PROPERTY,
                ref query, Marshal.SizeOf<NativeMethods.STORAGE_PROPERTY_QUERY>(),
                ref descriptor, Marshal.SizeOf<NativeMethods.DEVICE_SEEK_PENALTY_DESCRIPTOR>(),
                out _, IntPtr.Zero);

            return ok ? descriptor.IncursSeekPenalty : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            handle?.Dispose();
        }
    }
}
