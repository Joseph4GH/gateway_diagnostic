# 网关宿主机体检工具（gwcheck）

按 PRS《网关客户端「宿主机一键体检」设计方案 v1.1》用 C# 实现的运行环境评测工具。覆盖 M1 + M2 范围：
骨架/编排/规则引擎、10 组探针、运行权限能力矩阵、防火墙、双上下文探测、报告与诊断包。

设计红线（实现时逐条落实）：

- **阻塞项与评分分离**：`verdict.blockers` 独立成组，权限类置顶。
- **能力测试优先于配置读取**：权限项全部走「真写一个文件 / 真改一次注册表 / 真连一次端口」，ACL 仅用于失败归因。
- **双上下文**：同一套探针库，用户会话与服务 Session 0 各跑一次，结果并排。
- **体检自身不制造问题**：分组串行 + 组内并行、每探针独立超时、异常隔离、总预算、全部临时文件 `finally` 清理。
- **结论可执行**：每条 Fail/Warn 都带 `fixCommand`（`icacls` / `netsh` / `powercfg` / `w32tm`）。
- **可上报、可回归**：`report.json` 带 `rulesVersion` 与 `schemaVersion`。

---

## 1. 结构

```
Gateway.Diagnostics.sln
Directory.Build.props
src/
├── Gateway.Diagnostics/                # 类库（net8.0-windows，零 UI 依赖）
│   ├── Abstractions/                   # IProbe / ProbeOutcome / AssessmentReport / HostCheckOptions
│   ├── Interop/                        # 原生封装：token、SCM、Restart Manager、MQTT 最小栈、SNTP
│   ├── Probes/                         # 10 组探针 + 磁盘/CPU 基准
│   ├── Runtime/                        # 编排器 / 规则引擎 / 报告汇总 / 探针注册
│   ├── Reporting/                      # 机器指纹
│   └── rules.json                      # 阈值与文案（外置，带 version）
└── Gateway.Diagnostics.Cli/            # 控制台宿主 gwcheck.exe
    ├── ConsoleRenderer.cs              # PRS §7.1 的报告版式（含双列视角）
    ├── HtmlReportWriter.cs             # 单文件 HTML 报告
    ├── DiagnosticPackage.cs            # 售后诊断包（zip）
    ├── SelfTest.cs                     # 规则引擎/评分/双上下文自测
    └── Program.cs
```

**刻意不引入任何 NuGet 依赖**：服务查询走 `advapi32` SCM API，防火墙走 COM/netsh，文件占用走
`rstrtmgr.dll`，串口走注册表 + `CreateFile`，MQTT 自写 3.1.1 最小协议栈。这样做的直接收益：
离线可构建、`PublishTrimmed` 不会挂、避开中文系统 `PerformanceCounter` 类名本地化异常。

## 2. 构建与运行

```bash
dotnet build Gateway.Diagnostics.sln -c Release
dotnet run --project src/Gateway.Diagnostics.Cli -- --help
```

现场部署建议框架依赖发布（体积小）：

```bash
dotnet publish src/Gateway.Diagnostics.Cli -c Release -r win-x64 --self-contained false -o out
# out/gwcheck.exe + out/rules.json + out/Gateway.Diagnostics.dll
```

> `rules.json` 必须与 exe 同目录（已同时嵌入为后备资源，缺失时自动回退）。

### 常用命令

```bash
# 快速体检（预算 20s）
gwcheck.exe --data-dir "D:\GWData" --broker mqtt.example.com --vid 1A86 --pid 7523

# 深度体检（预算 90s）+ HTML + 诊断包
gwcheck.exe --deep --data-dir "D:\GWData" --broker mqtt.example.com \
            --json report.json --html auto --zip auto

# 服务侧自检（由服务进程以 SYSTEM 身份拉起，写 selfcheck.json）
gwcheck.exe --service-selfcheck

# 规则引擎/评分自测；CPU 基准校准
gwcheck.exe --self-test
gwcheck.exe --calibrate
```

完整参数见 `gwcheck.exe --help`；也可用 `gwcheck.json` 固化现场参数（默认读当前目录同名文件，`--config` 指定）。

退出码：`0` 推荐安装 / `1` 有风险 / `2` 存在阻塞项 / `4` 执行失败 —— 方便安装脚本直接判分支。

## 3. 判定与评分

|条件|结论|level|
|-|-|-|
|存在阻塞项|不满足运行要求|`not_ready`|
|无阻塞且 ≥80|推荐安装|`ready`|
|无阻塞且 60–79|可以安装，有风险|`risk`|
|无阻塞且 <60|不建议安装|`not_recommended`|

- 维度权重：磁盘 20 / 网络与防火墙 22 / 运行权限 16 / CPU 15 / 设备接口 12 / 内存 10 / 系统环境 5。
- 项内计分：Pass=1、Warn=0.5、Fail=0；**Skipped / Error / Unsupported 不计入分母**（一次 WMI/COM 异常不会把好机器判死）。
- 所有阈值、文案、阻塞线都在 `rules.json`，支持三种规则：`threshold`（数值）、`map`（枚举）、`info`（仅展示不评分，如端口矩阵行）。
- `cpuBaselineOpsPerMs` 是相对分基准，**上线 1–2 个月后必须用现场上报数据回归校准**；`--calibrate` 可打印本机建议值。

## 4. 服务侧接入（双上下文）

PRS §3.1 要求服务侧自检在 `OnStart` 里异步 fire-and-forget，绝不能拖慢 SCM 的 30 秒启动窗口：

```csharp
protected override void OnStart(string[] args)
{
    // 起独立进程跑，服务本体不加载任何探针代码，也不阻塞 OnStart
    Task.Run(() =>
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(AppContext.BaseDirectory, "gwcheck.exe"),
                Arguments = "--service-selfcheck --data-dir \"D:\\GWData\" --broker mqtt.example.com",
                UseShellExecute = false,
                CreateNoWindow = true
            });
        }
        catch { /* 自检失败不能影响服务启动 */ }
    });
}
```

- 结果固定落 `%ProgramData%\Gateway\diagnostics\selfcheck.json`（所有账户可读，**不能落用户目录**）。
- 主程序默认读取 **≤30 分钟**的自检结果并并排展示；过期/缺失只降级为「服务视角不可用」，不判红。
- 服务侧探针集合是用户侧子集：自动跳过磁盘/CPU 基准与 UI 相关项，避免与业务争抢 IO。

## 5. 验收场景（PRS §10.3 六项）自查

|场景|构造方式|期望|
|-|-|-|
|数据目录不可写|`icacls "D:\GWData" /deny "%USERNAME%:(W)"`|`perm.data_dir_write` Fail + 阻塞 + `icacls` 修复命令|
|数据目录是映射盘|把 `--data-dir` 指到 `Z:\` 映射盘|`perm.data_dir_scope`=`mapped`，服务视角阻塞|
|VirtualStore 痕迹|手建 `%LOCALAPPDATA%\VirtualStore\Program Files\Gateway\x.config`|`perm.virtualstore`=`present` → 阻塞|
|出站防火墙 BLOCK|`netsh advfirewall firewall add rule name="Block GW" dir=out program="...\Gateway.exe" action=block`|端口矩阵全红 + `net.firewall_app_rule` 阻塞|
|时钟偏差 10 分钟|`date /t` 手动改系统时间|`net.clock_skew` 阻塞，分层链卡在 TLS|
|双实例|起两个网关实例|`os.duplicate_instance` 报进程名 + PID|

已实测通过的三项（本机验证记录）：数据目录不可写（退出码 2、单阻塞项、修复命令正确）、
双实例检测（`--exe cmd` 命中 3 个 PID）、服务侧自检 + 双视角合并（30 分钟内采信）。
另外实测了「端口上不是 MQTT」的归因（返回 ASCII `H` → 提示端口/协议配错）、本地端口 urlacl 缺失（`bind_denied` + `netsh http add urlacl` 修复命令）。

## 6. 已知限制

- **BLE 无线电开关状态**：不引入 WinRT 投影（避免 `net8.0-windows10.0.x` 目标框架依赖），
  只按协议栈/驱动/已知无线电判断，`dev.ble` 在「有驱动但未发现无线电」时给 Warn 而非 Fail。
  若需要精确到「无线电是否被飞行模式关闭」，可另建一个 `net8.0-windows10.0.19041` 适配器项目。
- **SeServiceLogonRight** 依赖 `secedit /export`，非管理员一律 `Skipped`（PRS 明确不得为体检提权）。
- **上报通道（M3）未实现**：报告已按 `POST /api/v1/gateway/diagnostics/host-check` 的 body 结构生成，
  接服务端时直接 `HttpClient.PostAsJsonAsync(url, report)` 即可；隐私开关（是否上传）需由 UI 显式同意。
- **dxdiag** 默认不采集（40s 级），需要时加 `--dxdiag`。
- **MTU / 分片**（PRS §4.4 深度模式可选项）未实现：需要带 DF 位的大包写入测试，本轮先留白。
- 磁盘基准顺序写默认 32MB（深度 64MB）、4K 随机写 150 次（深度 300 次），全部在 `finally` 删除；
  剩余空间 <2GB 直接跳过。

## 7. 隐私

- 机器指纹 = `SHA256(MachineGuid + 首个物理网卡 MAC)` 前 16 位，不可反推。
- 报告不含用户名明文路径与设备 ID；诊断包内日志、netsh/icacls 输出统一做 `<user>` / `<host>` 脱敏。
- 体检本身不修改任何系统设置，只给可复制命令；「一键修复」不在本工具范围内（PRS 附则）。
