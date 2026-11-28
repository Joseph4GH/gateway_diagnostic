using System.IO.Compression;
using System.Text;
using Gateway.Diagnostics.Abstractions;
using Gateway.Diagnostics.Interop;
using Gateway.Diagnostics.Runtime;

namespace Gateway.Diagnostics.Cli;

/// <summary>
/// 诊断包（售后用）：report.json + selfcheck.json + 最近日志（脱敏）+ 防火墙/urlacl/icacls/powercfg 输出。
/// 权限类工单如果缺 netsh advfirewall 与 icacls 这两份东西，基本要来回三轮。
/// </summary>
public static class DiagnosticPackage
{
    public static string Build(AssessmentReport report, HostCheckOptions options, string? reportJsonPath,
        string? selfCheckPath, string outPath, bool includeDxDiag = false)
    {
        var work = Path.Combine(Path.GetTempPath(), "gwdiag_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);

        try
        {
            if (reportJsonPath is not null && File.Exists(reportJsonPath))
            {
                File.Copy(reportJsonPath, Path.Combine(work, "report.json"), true);
            }
            else
            {
                File.WriteAllText(Path.Combine(work, "report.json"), ReportWriter.ToJson(report), new UTF8Encoding(false));
            }

            if (selfCheckPath is not null && File.Exists(selfCheckPath))
            {
                File.Copy(selfCheckPath, Path.Combine(work, "selfcheck.json"), true);
            }

            Capture(work, "firewall.txt", "netsh.exe",
                ["advfirewall", "show", "allprofiles"], TimeSpan.FromSeconds(15));
            Capture(work, "urlacl.txt", "netsh.exe", ["http", "show", "urlacl"], TimeSpan.FromSeconds(15));
            Capture(work, "icacls-data-dir.txt", "icacls.exe", [options.DataDirectory], TimeSpan.FromSeconds(15));
            Capture(work, "powercfg.txt", "powercfg.exe", ["/q"], TimeSpan.FromSeconds(20));
            Capture(work, "power-active.txt", "powercfg.exe", ["/getactivescheme"], TimeSpan.FromSeconds(10));

            WriteSerialDevices(Path.Combine(work, "serial-ports.txt"));

            if (includeDxDiag)
            {
                var produced = Path.Combine(work, "dxdiag.tmp");
                Capture(work, "dxdiag-cmd.txt", "dxdiag.exe", ["/t", produced, "/whql:off"],
                    TimeSpan.FromSeconds(40));
                if (File.Exists(produced))
                {
                    var text = ReadTextSafe(produced);
                    File.WriteAllText(Path.Combine(work, "dxdiag.txt"),
                        Redact(text.Length > 400_000 ? text[..400_000] : text), new UTF8Encoding(false));
                    TryDelete(produced);
                }
            }

            CollectLogs(work, options);

            var dir = Path.GetDirectoryName(Path.GetFullPath(outPath));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            TryDelete(outPath);
            ZipFile.CreateFromDirectory(work, outPath, CompressionLevel.Optimal, false);
            return outPath;
        }
        finally
        {
            try
            {
                Directory.Delete(work, true);
            }
            catch
            {
                // 临时目录清理失败不影响交付
            }
        }
    }

    private static void Capture(string work, string fileName, string exe, string[] args, TimeSpan timeout)
    {
        try
        {
            var result = ProcessRunner.Run(exe, args, timeout);
            var text = $"# {exe} {string.Join(' ', args)}\n# exit={result.ExitCode} timedOut={result.TimedOut}\n\n" +
                       Redact(result.Combined);
            File.WriteAllText(Path.Combine(work, fileName), text, new UTF8Encoding(false));
        }
        catch (Exception ex)
        {
            File.WriteAllText(Path.Combine(work, fileName), "# 采集失败：" + ex.Message, new UTF8Encoding(false));
        }
    }

    private static void WriteSerialDevices(string path)
    {
        try
        {
            using var comm = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\DEVICEMAP\SERIALCOMM");
            var sb = new StringBuilder("# 串口枚举（HARDWARE\\DEVICEMAP\\SERIALCOMM）\n");
            if (comm is not null)
            {
                foreach (var name in comm.GetValueNames())
                {
                    sb.AppendLine($"{comm.GetValue(name)}  ←  {name}");
                }
            }

            sb.AppendLine();
            sb.AppendLine("# USB 串口驱动服务（Enum\\USB 下带 PortName 的设备）");
            using var usb = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USB");
            if (usb is not null)
            {
                foreach (var vidPid in usb.GetSubKeyNames().Where(n => n.StartsWith("VID_", StringComparison.OrdinalIgnoreCase)))
                {
                    using var key = usb.OpenSubKey(vidPid);
                    if (key is null) continue;
                    foreach (var instance in key.GetSubKeyNames())
                    {
                        using var ik = key.OpenSubKey(instance);
                        if (ik is null) continue;
                        using var dp = ik.OpenSubKey("Device Parameters");
                        var port = dp?.GetValue("PortName") as string;
                        if (string.IsNullOrWhiteSpace(port)) continue;
                        sb.AppendLine($"{port}  {vidPid}  service={ik.GetValue("Service")}  name={ik.GetValue("FriendlyName")}");
                    }
                }
            }

            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }
        catch (Exception ex)
        {
            File.WriteAllText(path, "# 采集失败：" + ex.Message, new UTF8Encoding(false));
        }
    }

    /// <summary>最近 7 天日志，最多 15 个文件 / 20MB，内容脱敏（用户名、机器名）。</summary>
    private static void CollectLogs(string work, HostCheckOptions options)
    {
        var logDir = options.LogSourceDirectory ?? options.LogDirectory;
        if (string.IsNullOrWhiteSpace(logDir) || !Directory.Exists(logDir)) return;

        var target = Path.Combine(work, "logs");
        Directory.CreateDirectory(target);

        try
        {
            var since = DateTime.Now.AddDays(-7);
            long total = 0;
            var files = new DirectoryInfo(logDir).EnumerateFiles("*", SearchOption.AllDirectories)
                .Where(f => f.LastWriteTime >= since && f.Extension is ".log" or ".txt" or ".json")
                .OrderByDescending(f => f.LastWriteTime)
                .Take(15);

            foreach (var file in files)
            {
                if (total > 20L * 1024 * 1024) break;
                var text = ReadTextSafe(file.FullName);
                if (text.Length > 4_000_000) text = text[..4_000_000] + "\n…（已截断）";
                var safe = Redact(text);
                var name = $"logs/{file.Name}";
                File.WriteAllText(Path.Combine(work, name), safe, new UTF8Encoding(false));
                total += safe.Length;
            }
        }
        catch
        {
            // 日志不可读不算失败
        }
    }

    private static string ReadTextSafe(string path)
    {
        try
        {
            return File.ReadAllText(path);
        }
        catch
        {
            return "";
        }
    }

    private static string Redact(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;
        var user = Environment.UserName;
        var machine = Environment.MachineName;
        var result = text;
        if (!string.IsNullOrWhiteSpace(user))
        {
            result = result.Replace(user, "<user>", StringComparison.OrdinalIgnoreCase);
        }

        if (!string.IsNullOrWhiteSpace(machine))
        {
            result = result.Replace(machine, "<host>", StringComparison.OrdinalIgnoreCase);
        }

        return result;
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // ignore
        }
    }
}
