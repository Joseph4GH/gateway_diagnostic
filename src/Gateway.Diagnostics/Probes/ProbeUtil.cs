using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace Gateway.Diagnostics.Probes;

internal enum PathKind
{
    LocalFixed,
    Network,
    Removable,
    CloudSync,
    CdRom,
    Unknown
}

internal sealed record WriteProbeResult(
    bool Create, bool Write, bool Flush, bool Rename, bool Delete, bool ExclusiveOpen, bool ReadBack,
    string? Error, string? ErrorStage)
{
    public bool AllOk => Create && Write && Flush && Rename && Delete && ExclusiveOpen && ReadBack;

    public string StageSummary =>
        $"创建{(Create ? "✅" : "⛔")} 写{(Write ? "✅" : "⛔")} 落盘{(Flush ? "✅" : "⛔")} " +
        $"改名{(Rename ? "✅" : "⛔")} 删除{(Delete ? "✅" : "⛔")} 独占打开{(ExclusiveOpen ? "✅" : "⛔")}";
}

internal static class ProbeUtil
{
    /// <summary>真实动作测试：建临时文件 → 写 → 落盘 → 改名 → 删除 → 独占打开 → 读回。ACL 只用于事后归因。</summary>
    public static WriteProbeResult TestDirectoryWrite(string dir, int bytes = 4096)
    {
        var create = false;
        var write = false;
        var flush = false;
        var rename = false;
        var delete = false;
        var exclusive = false;
        var readBack = false;
        string? error = null;
        string? stage = null;

        var file = Path.Combine(dir, $".gw_probe_{Guid.NewGuid():N}.tmp");
        var renamed = file + ".ren";

        try
        {
            if (!Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
                create = true;
            }

            using (var fs = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096,
                       FileOptions.WriteThrough))
            {
                create = true;
                var buffer = new byte[bytes];
                Random.Shared.NextBytes(buffer);
                fs.Write(buffer, 0, buffer.Length);
                write = true;
                fs.Flush(true); // 真落盘，绕过系统缓存
                flush = true;
            }

            File.Move(file, renamed);
            rename = true;

            using (var read = new FileStream(renamed, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                exclusive = true;
                var probe = new byte[1];
                readBack = read.Read(probe, 0, 1) == 1;
            }

            File.Delete(renamed);
            delete = true;
        }
        catch (UnauthorizedAccessException ex)
        {
            error = "拒绝访问（ACL / 安全软件 / 受控文件夹访问）：" + ex.Message;
            stage = StageOf(create, write, flush, rename);
        }
        catch (IOException ex)
        {
            error = "IO 错误（可能被占用 / 只读卷 / 配额）：" + ex.Message;
            stage = StageOf(create, write, flush, rename);
        }
        catch (Exception ex)
        {
            error = $"{ex.GetType().Name}: {ex.Message}";
            stage = StageOf(create, write, flush, rename);
        }
        finally
        {
            TryDelete(file);
            TryDelete(renamed);
        }

        return new WriteProbeResult(create, write, flush, rename, delete, exclusive, readBack, error, stage);
    }

    private static string StageOf(bool create, bool write, bool flush, bool rename)
    {
        if (!create) return "创建文件";
        if (!write) return "写入数据";
        if (!flush) return "刷盘";
        if (!rename) return "重命名";
        return "删除/独占打开";
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // 清理失败不掩盖主结论
        }
    }

    /// <summary>ACL 归因：仅在实测失败时调用，给出人类可读的原因；失败返回 null，绝不能因此丢掉主结论。</summary>
    public static string? ExplainAcl(string dir)
    {
        try
        {
            var info = new DirectoryInfo(dir);
            if (!info.Exists) return "目录不存在（创建即失败，先确认父目录与 ACL/安全软件）";

            var security = info.GetAccessControl(AccessControlSections.Access);
            using var identity = WindowsIdentity.GetCurrent();
            var sids = new HashSet<SecurityIdentifier>();
            if (identity.User is not null) sids.Add(identity.User);
            foreach (var group in identity.Groups ?? [])
            {
                if (group is SecurityIdentifier sid) sids.Add(sid);
            }

            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .Where(r => r.IdentityReference is SecurityIdentifier s && sids.Contains(s))
                .Select(r =>
                    $"{(r.AccessControlType == AccessControlType.Allow ? "Allow" : "Deny")} {r.FileSystemRights} ← {r.IdentityReference}")
                .ToArray();

            return rules.Length == 0 ? "当前身份未匹配到任何显式 ACE" : string.Join("; ", rules);
        }
        catch
        {
            return null;
        }
    }

    public static PathKind ClassifyPath(string path)
    {
        try
        {
            var expanded = Environment.ExpandEnvironmentVariables(path);
            if (expanded.StartsWith(@"\\", StringComparison.Ordinal))
            {
                // \\?\ 前缀是本地长路径，其余 UNC 都是网络
                return expanded.StartsWith(@"\\?\", StringComparison.Ordinal) ? PathKind.LocalFixed : PathKind.Network;
            }

            if (LooksLikeCloudSync(expanded)) return PathKind.CloudSync;

            var root = Path.GetPathRoot(expanded);
            if (string.IsNullOrEmpty(root)) return PathKind.Unknown;

            var drive = new DriveInfo(root);
            return drive.DriveType switch
            {
                DriveType.Fixed => PathKind.LocalFixed,
                DriveType.Network => PathKind.Network,
                DriveType.Removable => PathKind.Removable,
                DriveType.CDRom => PathKind.CdRom,
                DriveType.Ram => PathKind.Unknown,
                _ => PathKind.Unknown
            };
        }
        catch
        {
            return PathKind.Unknown;
        }
    }

    private static bool LooksLikeCloudSync(string path)
    {
        string[] markers =
        [
            "OneDrive", "Dropbox", "Google Drive", "iCloudDrive", "iCloud Drive",
            "Nutstore", "坚果云", "BaiduNetdisk", "百度网盘", "WeDrive", "微云", "Seafile", "SynologyDrive"
        ];
        return markers.Any(m => path.Contains(m, StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsUnderUserProfile(string path)
    {
        try
        {
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (string.IsNullOrEmpty(profile)) return false;
            var normalized = Path.GetFullPath(path).TrimEnd('\\') + "\\";
            var userRoot = Path.GetFullPath(profile).TrimEnd('\\') + "\\";
            return normalized.StartsWith(userRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static bool IsUnderProgramFiles(string path)
    {
        try
        {
            var normalized = Path.GetFullPath(path);
            foreach (var folder in new[]
                     {
                         Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                         Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
                     })
            {
                if (string.IsNullOrEmpty(folder)) continue;
                if (normalized.StartsWith(Path.GetFullPath(folder), StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        catch
        {
            // ignore
        }

        return false;
    }

    /// <summary>轻量可用性检查（不落 4K 数据），用于基准测试选目录。</summary>
    public static bool CanWrite(string dir)
    {
        var probe = Path.Combine(dir, $".gw_canwrite_{Guid.NewGuid():N}.tmp");
        try
        {
            Directory.CreateDirectory(dir);
            using (var fs = new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1,
                       FileOptions.DeleteOnClose))
            {
                fs.WriteByte(0);
            }

            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            TryDelete(probe);
        }
    }

    public static double? GetFreeSpaceGb(string path)    {
        try
        {
            var root = Path.GetPathRoot(Environment.ExpandEnvironmentVariables(path));
            if (string.IsNullOrEmpty(root)) return null;
            var drive = new DriveInfo(root);
            return drive.IsReady ? Math.Round(drive.AvailableFreeSpace / 1024d / 1024d / 1024d, 2) : null;
        }
        catch
        {
            return null;
        }
    }

    public static string? ReadRegistryString(RegistryHive hive, RegistryView view, string subKey, string name)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var key = baseKey.OpenSubKey(subKey);
            return key?.GetValue(name)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    public static int? ReadRegistryInt(RegistryHive hive, RegistryView view, string subKey, string name)
    {
        var raw = ReadRegistryString(hive, view, subKey, name);
        return int.TryParse(raw, out var value) ? value : null;
    }
}
