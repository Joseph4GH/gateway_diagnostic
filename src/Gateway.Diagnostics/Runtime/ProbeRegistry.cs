using System.Text.Json;
using System.Text.Json.Serialization;
using Gateway.Diagnostics.Abstractions;

namespace Gateway.Diagnostics.Runtime;

public static class ProbeRegistry
{
    /// <summary>全部探针。服务侧由编排器按 Scope 过滤掉重量级/UI 相关项。</summary>
    public static IReadOnlyList<IProbe> Create() =>
    [
        new Probes.CpuBenchmarkProbe(),
        new Probes.DiskBenchmarkProbe(),
        new Probes.NetworkProbe(),
        new Probes.ClockProbe(),
        new Probes.FirewallProbe(),
        new Probes.LocalPortProbe(),
        new Probes.PermissionProbe(),
        new Probes.ServiceProbe(),
        new Probes.DiskProbe(),
        new Probes.CpuProbe(),
        new Probes.MemoryProbe(),
        new Probes.SerialProbe(),
        new Probes.BleProbe(),
        new Probes.VirtualizationProbe(),
        new Probes.OsEnvironmentProbe()
    ];
}

public static class ReportWriter
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public static string ToJson(AssessmentReport report) =>
        JsonSerializer.Serialize(report, JsonOptions);

    public static string WriteJson(AssessmentReport report, string path)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var json = ToJson(report);
        File.WriteAllText(path, json, System.Text.Encoding.UTF8);
        return path;
    }

    public static AssessmentReport? TryLoad(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            return JsonSerializer.Deserialize<AssessmentReport>(File.ReadAllText(path), JsonOptions);
        }
        catch
        {
            return null;
        }
    }
}
