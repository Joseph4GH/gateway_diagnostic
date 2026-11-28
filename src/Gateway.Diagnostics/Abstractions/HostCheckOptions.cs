namespace Gateway.Diagnostics.Abstractions;

/// <summary>体检输入参数。全部来自命令行或 gwcheck.json，不写死在代码里。</summary>
public sealed class HostCheckOptions
{
    /// <summary>业务数据目录（SQLite/历史数据落盘）。默认 %ProgramData%\Gateway\data。</summary>
    public string DataDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gateway", "data");

    public string LogDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gateway", "logs");

    public string ConfigDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gateway", "config");

    /// <summary>注册表配置项路径，如 HKEY_LOCAL_MACHINE\SOFTWARE\Gateway。</summary>
    public string RegistryConfigPath { get; set; } = @"HKEY_CURRENT_USER\Software\Gateway";

    public string ServiceName { get; set; } = "GatewayService";

    public string ProductName { get; set; } = "Gateway";

    /// <summary>主程序文件名（防火墙规则匹配、双实例检测用）。</summary>
    public string ExecutableName { get; set; } = "Gateway.exe";

    /// <summary>broker 域名。为空时网络分层链整体 Skipped（不判红）。</summary>
    public string BrokerHost { get; set; } = "";

    public int[] BrokerPorts { get; set; } = [8883, 443, 1883];

    public string? MqttUserName { get; set; }

    public string? MqttPassword { get; set; }

    /// <summary>待测端口矩阵中，明文端口（不做 TLS 的端口）。</summary>
    public int MqttPlaintextPort { get; set; } = 1883;

    /// <summary>本地管理接口端口（HttpListener），0 表示不检测。</summary>
    public int LocalHttpPort { get; set; }

    /// <summary>是否启用 BLE 采集模式（决定 BLE 不支持是否阻塞）。</summary>
    public bool BleMode { get; set; }

    /// <summary>探测器期望的 USB 串口 VID（十六进制，如 "1A86"）。</summary>
    public string[] ExpectedSerialVids { get; set; } = [];

    public string[] ExpectedSerialPids { get; set; } = [];

    public CheckMode Mode { get; set; } = CheckMode.Quick;

    /// <summary>禁用磁盘/CPU 基准（服务侧自检必须禁用，避免与业务争抢）。</summary>
    public bool DisableBenchmarks { get; set; }

    /// <summary>诊断包与日志目录（脱敏导出）。</summary>
    public string? LogSourceDirectory { get; set; }

    /// <summary>服务侧自检结果落盘目录（所有账户可读）。</summary>
    public string ServiceSelfCheckDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Gateway", "diagnostics");

    public double CpuBaselineOpsPerMs { get; set; }

    /// <summary>总预算（秒）。超时后停止调度剩余探针，已完成的照常出报告。</summary>
    public int TotalBudgetSeconds { get; set; }

    public HostCheckOptions Normalize()
    {
        DataDirectory = Clean(DataDirectory);
        LogDirectory = Clean(LogDirectory);
        ConfigDirectory = Clean(ConfigDirectory);
        ServiceSelfCheckDirectory = Clean(ServiceSelfCheckDirectory);
        BrokerHost = (BrokerHost ?? "").Trim();
        BrokerPorts = (BrokerPorts is { Length: > 0 } ? BrokerPorts : [8883, 443, 1883])
            .Where(p => p is > 0 and < 65536).Distinct().ToArray();
        ExpectedSerialVids = ExpectedSerialVids.Select(v => v.Trim().ToUpperInvariant()).Where(v => v.Length > 0).ToArray();
        ExpectedSerialPids = ExpectedSerialPids.Select(v => v.Trim().ToUpperInvariant()).Where(v => v.Length > 0).ToArray();
        if (TotalBudgetSeconds <= 0)
        {
            TotalBudgetSeconds = Mode == CheckMode.Deep ? 90 : 20;
        }

        return this;
    }

    private static string Clean(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "";
        var expanded = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        try
        {
            return Path.GetFullPath(expanded).TrimEnd('\\', '/');
        }
        catch
        {
            return expanded;
        }
    }
}
