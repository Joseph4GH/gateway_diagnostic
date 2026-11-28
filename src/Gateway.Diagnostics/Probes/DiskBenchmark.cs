using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Gateway.Diagnostics.Probes;

internal sealed record DiskBenchResult(
    double? SeqWriteMbps,
    double? Random4kP95Ms,
    bool UsedNoBuffering,
    bool SizeLimited,
    string? Note);

/// <summary>
/// 磁盘基准：顺序写吞吐 + 4K 随机写 p95（不测平均值，平均值会被缓存命中掩盖真实卡顿）。
/// FILE_FLAG_NO_BUFFERING 要求缓冲区地址、偏移、长度都按 4096 对齐，否则 ERROR_INVALID_PARAMETER。
/// </summary>
internal static class DiskBenchmark
{
    private const uint GenericWrite = 0x40000000;
    private const uint CreateAlways = 2;
    private const uint FileAttributeNormal = 0x80;
    private const uint FileFlagNoBuffering = 0x20000000;
    private const uint FileFlagWriteThrough = 0x80000000;
    private const int Alignment = 4096;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateFileW")]
    private static extern SafeFileHandle CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WriteFile(SafeFileHandle hFile, IntPtr lpBuffer, int nNumberOfBytesToWrite,
        out int lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFilePointerEx(SafeFileHandle hFile, long liDistanceToMove,
        out long lpNewFilePointer, uint dwMoveMethod);

    public static DiskBenchResult Run(string directory, bool deep)
    {
        try
        {
            Directory.CreateDirectory(directory);
        }
        catch (Exception ex)
        {
            return new DiskBenchResult(null, null, false, false, "无法创建基准目录（" + ex.GetType().Name + "）：" + ex.Message);
        }

        var seqBytes = (deep ? 64 : 32) * 1024 * 1024;
        var randomSamples = deep ? 300 : 150;
        var file = Path.Combine(directory, $"gw_bench_{Guid.NewGuid():N}.tmp");

        var usedNoBuffering = true;
        string? note = null;
        double? seqMbps = null;
        double? p95 = null;

        SafeFileHandle? handle = null;
        var buffer = IntPtr.Zero;
        var raw = IntPtr.Zero;

        try
        {
            handle = CreateFile(file, GenericWrite, 0, IntPtr.Zero, CreateAlways,
                FileAttributeNormal | FileFlagNoBuffering | FileFlagWriteThrough, IntPtr.Zero);

            if (handle.IsInvalid)
            {
                // 卷不支持无缓冲写（部分网络盘/虚拟盘）：退回写穿透模式
                usedNoBuffering = false;
                note = $"FILE_FLAG_NO_BUFFERING 不可用（Win32={Marshal.GetLastWin32Error()}），已退回 WriteThrough 模式，数值偏乐观";
                handle.Dispose();
                handle = null;
                return RunBuffered(file, seqBytes, randomSamples, note);
            }

            raw = Marshal.AllocHGlobal(1024 * 1024 + Alignment);
            var offset = (int)(Alignment - (long)raw % Alignment);
            buffer = raw + offset;

            const int chunk = 1024 * 1024;
            var sw = Stopwatch.StartNew();
            var written = 0;
            while (written < seqBytes)
            {
                var bytes = Math.Min(chunk, seqBytes - written);
                if (!WriteFile(handle, buffer, bytes, out var n, IntPtr.Zero) || n != bytes)
                {
                    throw new IOException($"WriteFile 失败，Win32={Marshal.GetLastWin32Error()}");
                }

                written += n;
            }

            sw.Stop();
            seqMbps = Math.Round(written / 1024d / 1024d / sw.Elapsed.TotalSeconds, 1);

            // 4K 随机写 p95
            var region = 8 * 1024 * 1024;
            var samples = new double[randomSamples];
            var rnd = new Random(42);
            for (var i = 0; i < randomSamples; i++)
            {
                var position = (long)rnd.Next(0, region / Alignment) * Alignment;
                if (!SetFilePointerEx(handle, position, out _, 0))
                {
                    throw new IOException($"SetFilePointerEx 失败，Win32={Marshal.GetLastWin32Error()}");
                }

                var t0 = Stopwatch.GetTimestamp();
                if (!WriteFile(handle, buffer, Alignment, out var n, IntPtr.Zero) || n != Alignment)
                {
                    throw new IOException($"随机写失败，Win32={Marshal.GetLastWin32Error()}");
                }

                var t1 = Stopwatch.GetTimestamp();
                samples[i] = (t1 - t0) * 1000d / Stopwatch.Frequency;
            }

            Array.Sort(samples);
            var index = Math.Clamp((int)Math.Ceiling(samples.Length * 0.95) - 1, 0, samples.Length - 1);
            p95 = Math.Round(samples[index], 2);
        }
        catch (Exception ex)
        {
            note = (note is null ? "" : note + "；") + $"{ex.GetType().Name}: {ex.Message}";
        }
        finally
        {
            if (buffer != IntPtr.Zero) buffer = IntPtr.Zero;
            if (raw != IntPtr.Zero) Marshal.FreeHGlobal(raw);
            handle?.Dispose();
            try
            {
                if (File.Exists(file)) File.Delete(file);
            }
            catch
            {
                // 清理失败不改变结论，报告里会记 note
                note = (note is null ? "" : note + "；") + "临时文件删除失败，请手动清理 " + file;
            }
        }

        return new DiskBenchResult(seqMbps, p95, usedNoBuffering, false, note);
    }

    private static DiskBenchResult RunBuffered(string file, int seqBytes, int randomSamples, string note)
    {
        double? seqMbps = null;
        double? p95 = null;
        try
        {
            using (var fs = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20,
                       FileOptions.WriteThrough))
            {
                var chunk = new byte[1 << 20];
                Random.Shared.NextBytes(chunk);
                var sw = Stopwatch.StartNew();
                var remaining = seqBytes;
                while (remaining > 0)
                {
                    var bytes = Math.Min(chunk.Length, remaining);
                    fs.Write(chunk, 0, bytes);
                    remaining -= bytes;
                }

                fs.Flush(true);
                sw.Stop();
                seqMbps = Math.Round(seqBytes / 1024d / 1024d / sw.Elapsed.TotalSeconds, 1);

                var samples = new double[randomSamples];
                var small = new byte[Alignment];
                for (var i = 0; i < randomSamples; i++)
                {
                    fs.Position = 0;
                    var t0 = Stopwatch.GetTimestamp();
                    fs.Write(small, 0, small.Length);
                    fs.Flush(true);
                    var t1 = Stopwatch.GetTimestamp();
                    samples[i] = (t1 - t0) * 1000d / Stopwatch.Frequency;
                }

                Array.Sort(samples);
                var index = Math.Clamp((int)Math.Ceiling(samples.Length * 0.95) - 1, 0, samples.Length - 1);
                p95 = Math.Round(samples[index], 2);
            }
        }
        finally
        {
            try
            {
                if (File.Exists(file)) File.Delete(file);
            }
            catch
            {
                // ignore
            }
        }

        return new DiskBenchResult(seqMbps, p95, false, false, note);
    }
}
