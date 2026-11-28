using System.Diagnostics;

namespace Gateway.Diagnostics.Interop;

internal sealed record ProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut)
{
    public bool Ok => !TimedOut && ExitCode == 0;
    public string Combined => (StdOut + Environment.NewLine + StdErr).Trim();
}

/// <summary>外部命令执行器（netsh / powercfg / wevtutil / secedit / icacls），带超时且隐藏窗口。</summary>
internal static class ProcessRunner
{
    public static ProcessResult Run(string fileName, IEnumerable<string> arguments, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
            StandardErrorEncoding = System.Text.Encoding.UTF8
        };
        foreach (var a in arguments) psi.ArgumentList.Add(a);

        try
        {
            using var p = new Process { StartInfo = psi };
            p.Start();
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();

            if (!p.WaitForExit((int)Math.Max(500, timeout.TotalMilliseconds)))
            {
                try { p.Kill(true); } catch { /* ignore */ }
                return new ProcessResult(-1, stdout.IsCompleted ? stdout.Result : "", "timeout", true);
            }

            var outText = stdout.IsCompleted ? stdout.Result : "";
            var errText = stderr.IsCompleted ? stderr.Result : "";
            return new ProcessResult(p.ExitCode, outText, errText, false);
        }
        catch (Exception ex)
        {
            return new ProcessResult(-1, "", ex.GetType().Name + ": " + ex.Message, false);
        }
    }
}
