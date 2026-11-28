using System.Security.Principal;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Microsoft.Win32;

namespace Gateway.Diagnostics.Probes;

/// <summary>
/// 运行权限实测（本方案的核心维度）。原则：ACL 只用于归因，判定一律靠真实动作。
/// </summary>
public sealed class PermissionProbe : ProbeBase
{
    public override string Id => "probe.permission";
    public override string Category => "permission";
    public override TimeSpan Timeout => TimeSpan.FromSeconds(30);

    public override Task<IReadOnlyList<ProbeOutcome>> RunAsync(IProbeContext ctx, CancellationToken ct)
    {
        var tag = Tag(ctx);
        var options = ctx.Options;
        var results = new List<ProbeOutcome>();

        results.Add(CheckDataDirScope(ctx, tag));
        results.AddRange(CheckDataDirWritable(ctx, tag));
        results.Add(CheckLogDir(ctx, tag));
        results.Add(CheckConfigDir(ctx, tag));
        results.Add(CheckRegistry(ctx, tag));
        results.Add(CheckServiceLogonRight(ctx, tag));
        results.Add(CheckServiceControl(ctx, tag));
        results.Add(CheckToken(ctx, tag));
        results.Add(CheckVirtualStore(ctx, tag));
        results.Add(CheckControlledFolderAccess(ctx, tag));
        results.Add(CheckFileLocks(ctx, tag));
        results.Add(CheckLongPath(ctx, tag));

        _ = options;
        return Task.FromResult<IReadOnlyList<ProbeOutcome>>(results);
    }

    private static ProbeOutcome CheckDataDirScope(IProbeContext ctx, string tag)
    {
        var dir = ctx.Options.DataDirectory;
        var kind = ProbeUtil.ClassifyPath(dir);
        var underProfile = ProbeUtil.IsUnderUserProfile(dir);

        var key = kind switch
        {
            PathKind.Network => "mapped",
            PathKind.CloudSync => "cloud",
            PathKind.Removable => "removable",
            _ when underProfile => "user_profile",
            _ => "local"
        };

        var evidence = kind switch
        {
            PathKind.Network => $"数据目录在映射盘/UNC 路径：{dir}（服务 Session 0 看不到映射盘，会报路径不存在）",
            PathKind.CloudSync => $"数据目录在云同步目录：{dir}（同步客户端会锁文件、占带宽，且服务侧可能不可见）",
            PathKind.Removable => $"数据目录在可移动磁盘：{dir}",
            _ when underProfile => $"数据目录在用户配置目录内：{dir}（服务账户无权访问其他用户目录）",
            _ => $"数据目录在本地固定盘：{dir}"
        };

        var isService = ctx.Scope == ProbeContextScope.ServiceOnly;
        var local = key == "local";

        // 服务视角下这条一旦不成立就是硬阻塞；用户视角先判 Fail 但不算阻塞（UI 能跑、服务不干活）
        return local
            ? Outcome.Pass("perm.data_dir_scope", evidence, key: key, scope: tag)
            : Outcome.Fail("perm.data_dir_scope", evidence,
                advice: "把数据目录改为本地固定盘路径（如 D:\\GatewayData 或 %ProgramData%\\Gateway\\data），不要用映射盘、桌面、OneDrive 或用户目录",
                fix: @"sc config GatewayService binPath= ""C:\Program Files\Gateway\Gateway.exe"" --data-dir ""%ProgramData%\Gateway\data""",
                blocker: isService, key: key, scope: tag);
    }

    private static IEnumerable<ProbeOutcome> CheckDataDirWritable(IProbeContext ctx, string tag)
    {
        var dir = ctx.Options.DataDirectory;
        var result = ProbeUtil.TestDirectoryWrite(dir);
        var acl = result.AllOk ? null : ProbeUtil.ExplainAcl(dir);

        var evidence = result.AllOk
            ? $"五步实测全部通过（{dir}）：{result.StageSummary}"
            : $"写入 {dir} 失败于「{result.ErrorStage}」：{result.Error}｜{result.StageSummary}";

        var main = result.AllOk
            ? Outcome.Pass("perm.data_dir_write", evidence, scope: tag)
            : Outcome.Fail("perm.data_dir_write", evidence,
                advice: "服务进程无法写入数据目录，历史数据会静默丢失。授予服务账户修改权限，或把数据目录迁到本地固定盘",
                fix: $@"icacls ""{dir}"" /grant ""NT AUTHORITY\SYSTEM:(OI)(CI)M"" /T",
                blocker: true, scope: tag)
                .With(m => m.FixCommand = $@"icacls ""{dir}"" /grant ""NT AUTHORITY\SYSTEM:(OI)(CI)M"" /T");

        if (acl is not null)
        {
            main.Raw["acl"] = acl;
        }

        // 细粒度子项：只作为明细（不重复计阻塞，根因由 perm.data_dir_write 承担）
        var detailKey = result.AllOk ? "all" : "partial";
        var detail = new ProbeOutcome
        {
            ProbeId = "perm.data_dir_rw",
            Status = result.AllOk ? ProbeStatus.Pass : ProbeStatus.Fail,
            Key = detailKey,
            Evidence = result.StageSummary + (acl is null ? "" : $"｜ACL 归因：{acl}"),
            IsBlocker = false,
            Scope = tag,
            Raw = new Dictionary<string, object?>
            {
                ["create"] = result.Create,
                ["write"] = result.Write,
                ["flush"] = result.Flush,
                ["rename"] = result.Rename,
                ["delete"] = result.Delete,
                ["exclusiveOpen"] = result.ExclusiveOpen,
                ["readBack"] = result.ReadBack,
                ["acl"] = acl
            }
        };

        return [main, detail];
    }

    private static ProbeOutcome CheckLogDir(IProbeContext ctx, string tag)
    {
        var dir = ctx.Options.LogDirectory;
        if (string.IsNullOrWhiteSpace(dir)) return Outcome.Skip("perm.log_dir_write", "未配置日志目录", tag);
        var result = ProbeUtil.TestDirectoryWrite(dir, 1024);
        if (result.AllOk) return Outcome.Pass("perm.log_dir_write", $"日志目录可写：{dir}", scope: tag);
        return Outcome.Fail("perm.log_dir_write", $"日志目录写入失败：{result.Error}",
            advice: "服务写不了日志，出问题后售后无法定位。请修正日志目录权限",
            fix: $@"icacls ""{dir}"" /grant ""NT AUTHORITY\SYSTEM:(OI)(CI)M"" /T",
            scope: tag);
    }

    private static ProbeOutcome CheckConfigDir(IProbeContext ctx, string tag)
    {
        var dir = ctx.Options.ConfigDirectory;
        if (string.IsNullOrWhiteSpace(dir)) return Outcome.Skip("perm.config_dir_write", "未配置配置目录", tag);

        var result = ProbeUtil.TestDirectoryWrite(dir, 512);
        var inProgramFiles = ProbeUtil.IsUnderProgramFiles(dir);

        if (result.AllOk)
        {
            return Outcome.Pass("perm.config_dir_write",
                $"配置目录可写：{dir}" + (inProgramFiles ? "（注意：位于 Program Files，升级时可能被 UAC 重定向）" : ""),
                scope: tag);
        }

        return Outcome.Fail("perm.config_dir_write",
            $"配置目录写入失败：{result.Error}" + (inProgramFiles ? "｜配置位于 Program Files，UAC 会把写入重定向到 VirtualStore" : ""),
            advice: "配置目录应设在 %ProgramData%\\Gateway\\config，不要放在 Program Files 下，否则改完重启又变回原样",
            fix: $@"icacls ""{dir}"" /grant ""NT AUTHORITY\SYSTEM:(OI)(CI)M"" /T",
            blocker: true, scope: tag);
    }

    private static ProbeOutcome CheckRegistry(IProbeContext ctx, string tag)
    {
        var path = ctx.Options.RegistryConfigPath;
        if (string.IsNullOrWhiteSpace(path)) return Outcome.Skip("perm.registry_write", "未配置注册表项", tag);

        var (hive, subKey) = ParseRegistryPath(path);
        var valueName = "GwCheckProbe";
        var marker = Guid.NewGuid().ToString("N");

        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using var key = baseKey.CreateSubKey(subKey, true);
            if (key is null) throw new UnauthorizedAccessException("CreateSubKey 返回 null");
            key.SetValue(valueName, marker, RegistryValueKind.String);
            var readBack = key.GetValue(valueName) as string;
            key.DeleteValue(valueName, false);

            if (readBack != marker)
            {
                return Outcome.Warn("perm.registry_write", $"{path} 写入后读回不一致",
                    advice: "注册表写入被策略或安全软件拦截，配置无法持久化", scope: tag);
            }

            return Outcome.Pass("perm.registry_write", $"注册表项可写：{path}（写入-读回-删除全部通过）", scope: tag);
        }
        catch (UnauthorizedAccessException ex)
        {
            if (hive == RegistryHive.LocalMachine && !ctx.IsElevated)
            {
                return Outcome.Warn("perm.registry_write",
                    $"{path} 写入被拒（当前未提权，无法区分是 UAC 还是 ACL）：{ex.Message}",
                    advice: "服务以 SYSTEM 身份运行通常可写 HKLM；请以管理员身份复测，或用服务侧自检确认",
                    scope: tag);
            }

            return Outcome.Fail("perm.registry_write", $"{path} 写入被拒绝：{ex.Message}",
                advice: "配置写不进注册表，重启后配置丢失。把配置项迁到 HKCU，或调整该项 ACL",
                blocker: true, scope: tag);
        }
        catch (Exception ex)
        {
            return Outcome.Fail("perm.registry_write", $"{path} 写入异常：{ex.GetType().Name}: {ex.Message}",
                advice: "注册表配置项不可写，配置无法持久化", blocker: true, scope: tag);
        }
    }

    private static (RegistryHive hive, string subKey) ParseRegistryPath(string path)
    {
        var text = path.Trim();
        var parts = text.Split('\\', 2, StringSplitOptions.None);
        var root = parts[0].Trim().ToUpperInvariant();
        var sub = parts.Length > 1 ? parts[1] : "";

        return root switch
        {
            "HKEY_LOCAL_MACHINE" or "HKLM" => (RegistryHive.LocalMachine, sub),
            "HKEY_CLASSES_ROOT" or "HKCR" => (RegistryHive.ClassesRoot, sub),
            "HKEY_USERS" or "HKU" => (RegistryHive.Users, sub),
            _ => (RegistryHive.CurrentUser, sub)
        };
    }

    private static ProbeOutcome CheckServiceLogonRight(IProbeContext ctx, string tag)
    {
        if (!ctx.IsElevated)
        {
            return Outcome.Skip("perm.service_logon_right",
                "需要管理员权限导出安全策略（secedit），未提权故未检测；此项不计入评分", tag);
        }

        var temp = Path.Combine(Path.GetTempPath(), $"gw_sec_{Guid.NewGuid():N}.inf");
        try
        {
            var result = ProcessRunner.Run("secedit.exe",
                ["/export", "/areas", "USER_RIGHTS", "/cfg", temp, "/quiet"], TimeSpan.FromSeconds(20));

            if (!File.Exists(temp))
            {
                return Outcome.Skip("perm.service_logon_right",
                    $"secedit 未生成导出文件（exit={result.ExitCode}）：{Truncate(result.Combined, 200)}", tag);
            }

            var text = ReadPolicyText(temp);
            var line = text.Split('\n')
                .Select(l => l.Trim())
                .FirstOrDefault(l => l.StartsWith("SeServiceLogonRight", StringComparison.OrdinalIgnoreCase));

            if (line is null)
            {
                return Outcome.Warn("perm.service_logon_right",
                    "本地安全策略中未显式定义 SeServiceLogonRight（默认仅 Administrators / LocalSystem / LocalService / NetworkService 具备）",
                    advice: "若服务使用自定义域账户，需在 secpol.msc → 本地策略 → 用户权限分配 → 作为服务登录 中显式添加该账户",
                    scope: tag);
            }

            var valuePart = line.Split('=', 2).ElementAtOrDefault(1) ?? "";
            var policySids = valuePart.Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.StartsWith("S-1-", StringComparison.Ordinal))
                .Select(TrySid)
                .Where(s => s is not null)
                .Cast<SecurityIdentifier>()
                .ToHashSet();

            var currentSids = CurrentSids();
            var granted = policySids.Overlaps(currentSids);

            // 服务账户是 SYSTEM 时天然具备该项权限
            var isSystemAccount = ctx.Identity.EndsWith(@"\SYSTEM", StringComparison.OrdinalIgnoreCase);
            if (granted || isSystemAccount)
            {
                return Outcome.Pass("perm.service_logon_right",
                    $"当前账户 {ctx.Identity} 具备「作为服务登录」权限（策略项：{Truncate(valuePart, 160)}）", scope: tag);
            }

            return Outcome.Fail("perm.service_logon_right",
                $"当前账户 {ctx.Identity} 在 SeServiceLogonRight 中未列出；服务启动会报 1069（登录失败）",
                advice: "secpol.msc → 本地策略 → 用户权限分配 → 作为服务登录，加入服务账户（或改用 LocalSystem）",
                blocker: true, scope: tag);
        }
        catch (Exception ex)
        {
            return Outcome.Skip("perm.service_logon_right", $"策略解析失败：{ex.GetType().Name}: {ex.Message}", tag);
        }
        finally
        {
            try
            {
                if (File.Exists(temp)) File.Delete(temp);
            }
            catch
            {
                // 临时文件清理失败不影响结论
            }
        }
    }

    private static string ReadPolicyText(string path)
    {
        var bytes = File.ReadAllBytes(path);
        // secedit 导出默认是 UTF-16 LE（带 BOM）
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return System.Text.Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return System.Text.Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        return System.Text.Encoding.UTF8.GetString(bytes);
    }

    private static SecurityIdentifier? TrySid(string text)
    {
        try
        {
            return new SecurityIdentifier(text);
        }
        catch
        {
            return null;
        }
    }

    private static HashSet<SecurityIdentifier> CurrentSids()
    {
        var set = new HashSet<SecurityIdentifier>();
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User is not null) set.Add(identity.User);
            foreach (var g in identity.Groups ?? [])
            {
                if (g is SecurityIdentifier sid) set.Add(sid);
            }
        }
        catch
        {
            // ignore
        }

        return set;
    }

    private static ProbeOutcome CheckServiceControl(IProbeContext ctx, string tag)
    {
        var name = ctx.Options.ServiceName;
        var snapshot = ServiceNative.Query(name);
        if (snapshot is null)
        {
            return Outcome.Skip("perm.service_control", $"服务 {name} 未安装，无控制权限可测", tag);
        }

        var (query, start, stop) = ServiceNative.TestControlRights(name);
        var key = (query, start, stop) switch
        {
            (true, true, true) => "full",
            (true, false, false) => "query_only",
            (false, _, _) => "none",
            _ => "partial"
        };

        var evidence = $"服务 {name}：查询={query} 启动={start} 停止={stop}";
        return key switch
        {
            "full" => Outcome.Pass("perm.service_control", evidence, key: key, scope: tag),
            "query_only" => Outcome.Warn("perm.service_control", evidence,
                advice: "当前身份只能查询服务状态，升级/重启会失败。需要管理员权限，或改用服务自重启机制", key: key, scope: tag),
            "none" => Outcome.Warn("perm.service_control", evidence,
                advice: "无法打开服务控制句柄，升级与重启都会失败；请以管理员运行安装/升级程序", key: key, scope: tag),
            _ => Outcome.Warn("perm.service_control", evidence,
                advice: "部分服务控制权限缺失，升级流程可能中断", key: key, scope: tag)
        };
    }

    private static ProbeOutcome CheckToken(IProbeContext ctx, string tag)
    {
        var elevation = HostIdentity.Elevation;
        var key = elevation switch
        {
            ElevationType.Full => "full",
            ElevationType.Limited => "limited",
            ElevationType.Default => "standard",
            _ => "unknown"
        };

        var evidence = $"令牌类型：{HostIdentity.ElevationText}｜会话 {ctx.SessionId}";
        return key switch
        {
            "full" => Outcome.Pass("perm.token_type", evidence, key: key, scope: tag),
            "limited" => Outcome.Warn("perm.token_type",
                evidence + "（IsInRole(Administrator) 在此状态下会返回 false，这就是「我是管理员却写不了 Program Files」的原因）",
                advice: "安装/升级需要右键「以管理员身份运行」，体检本身不会弹 UAC", key: key, scope: tag),
            "standard" => Outcome.Warn("perm.token_type", evidence,
                advice: "当前是标准用户，涉及服务的安装/升级会失败；需要管理员账户", key: key, scope: tag),
            _ => Outcome.Skip("perm.token_type", "无法读取令牌提权类型", tag)
        };
    }

    private static ProbeOutcome CheckVirtualStore(IProbeContext ctx, string tag)
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var product = ctx.Options.ProductName;
        var candidates = new[]
        {
            Path.Combine(localAppData, "VirtualStore", "Program Files", product),
            Path.Combine(localAppData, "VirtualStore", "Program Files (x86)", product),
            Path.Combine(localAppData, "VirtualStore", "Program Files")
        };

        var hits = candidates.Where(Directory.Exists).ToArray();
        if (hits.Length == 0)
        {
            return Outcome.Pass("perm.virtualstore", "未发现 VirtualStore 重定向痕迹", key: "none", scope: tag);
        }

        var detail = string.Join("; ", hits.Select(h =>
            $"{h}（{SafeFileCount(h)} 个文件）"));

        return Outcome.Fail("perm.virtualstore",
            $"发现 UAC 虚拟化影子目录：{detail}。说明有程序在往 Program Files 写配置，读到的是影子副本",
            advice: "卸载后重装到非 Program Files 目录，或把配置目录改到 %ProgramData%，并删除影子目录里的旧配置",
            fix: $@"rd /s /q ""{hits[0]}""",
            blocker: true, key: "present", scope: tag);
    }

    private static int SafeFileCount(string dir)
    {
        try
        {
            return Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Take(500).Count();
        }
        catch
        {
            return -1;
        }
    }

    private static ProbeOutcome CheckControlledFolderAccess(IProbeContext ctx, string tag)
    {
        const string cfaPath =
            @"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access";

        var enabled = ProbeUtil.ReadRegistryInt(RegistryHive.LocalMachine, RegistryView.Registry64, cfaPath,
            "EnableControlledFolderAccess");

        if (enabled is null or 0)
        {
            return Outcome.Pass("perm.cfa", "受控文件夹访问（CFA）未启用", key: "disabled", scope: tag);
        }

        var dataDir = ctx.Options.DataDirectory.TrimEnd('\\');
        var protectedFolders = new List<string>();
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(cfaPath + @"\ProtectedFolders");
            if (key is not null)
            {
                protectedFolders.AddRange(key.GetValueNames().Where(v => v.Contains('\\')));
            }
        }
        catch
        {
            // ignore
        }

        bool covered = protectedFolders.Any(f =>
        {
            try
            {
                var p = f.TrimEnd('\\');
                return dataDir.StartsWith(p, StringComparison.OrdinalIgnoreCase)
                       || p.StartsWith(dataDir, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        });

        var mode = enabled == 2 ? "审核模式" : "启用";
        var evidence = $"CFA {mode}；受保护目录 {protectedFolders.Count} 个" +
                       (protectedFolders.Count > 0 ? $"（{Truncate(string.Join("; ", protectedFolders), 200)}）" : "");

        if (covered)
        {
            return Outcome.Fail("perm.cfa",
                evidence + $"｜数据目录 {dataDir} 落在受保护范围内，写入会被静默拒绝且没有任何弹窗",
                advice: "把数据目录加入 CFA 允许列表，或迁到不受保护的位置（如 D:\\GatewayData）",
                fix: @"powershell -Command ""Add-MpPreference -ControlledFolderAccessAllowedApplications '<安装目录>\Gateway.exe'""",
                blocker: true, key: "covers", scope: tag);
        }

        return Outcome.Warn("perm.cfa", evidence,
            advice: "CFA 已启用但当前数据目录不在保护范围；若后续修改目录需重新确认", key: "enabled_not_covering",
            scope: tag);
    }

    private static ProbeOutcome CheckFileLocks(IProbeContext ctx, string tag)
    {
        var options = ctx.Options;
        var candidates = new List<string>();
        foreach (var dir in new[] { options.DataDirectory, options.LogDirectory })
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            try
            {
                candidates.AddRange(Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly)
                    .Where(f =>
                    {
                        var ext = Path.GetExtension(f).ToLowerInvariant();
                        return ext is ".db" or ".db3" or ".sqlite" or ".sqlite3" or ".log" or ".ldb" or ".wal";
                    })
                    .Take(30));
            }
            catch
            {
                // 目录不可读，交给权限项报告
            }
        }

        if (candidates.Count == 0)
        {
            return Outcome.Skip("perm.file_lock", "数据/日志目录下没有可检测的 db/log 文件", tag);
        }

        var lockers = RestartManager.GetLockers(candidates)
            .Where(l => l.ProcessId != Environment.ProcessId)
            .ToArray();

        if (lockers.Length == 0)
        {
            return Outcome.Pass("perm.file_lock", $"已检查 {candidates.Count} 个数据/日志文件，未被其他进程独占", scope: tag);
        }

        var detail = string.Join("; ", lockers.Select(l => $"{l.AppName} (PID {l.ProcessId}, 会话 {l.SessionId})"));
        var outcome = Outcome.Fail("perm.file_lock",
            $"关键文件被其他进程占用：{detail}",
            advice: "很可能是双实例并存。先停掉多余实例，否则 DB/日志打不开、数据会错乱",
            blocker: true, scope: tag);
        outcome.Raw["lockers"] = detail;
        return outcome;
    }

    private static ProbeOutcome CheckLongPath(IProbeContext ctx, string tag)
    {
        var dir = ctx.Options.DataDirectory;
        if (dir.Length <= 240)
        {
            return Outcome.Pass("perm.long_path", $"数据目录长度 {dir.Length}，未超过 240 字符", key: "n/a", scope: tag);
        }

        var enabled = ProbeUtil.ReadRegistryInt(RegistryHive.LocalMachine, RegistryView.Registry64,
            @"SYSTEM\CurrentControlSet\Control\FileSystem", "LongPathsEnabled");

        return enabled == 1
            ? Outcome.Pass("perm.long_path", $"路径长度 {dir.Length} > 240，但已启用 LongPathsEnabled", key: "enabled", scope: tag)
            : Outcome.Warn("perm.long_path", $"路径长度 {dir.Length} > 240 且未启用长路径支持",
                advice: "深层目录创建会失败。缩短数据目录路径，或启用 LongPathsEnabled + 应用清单 longPathAware",
                fix: @"reg add ""HKLM\SYSTEM\CurrentControlSet\Control\FileSystem"" /v LongPathsEnabled /t REG_DWORD /d 1 /f",
                key: "disabled", scope: tag);
    }

    private static string Truncate(string text, int max) =>
        string.IsNullOrEmpty(text) ? "" : text.Length <= max ? text : text[..max] + "…";
}
