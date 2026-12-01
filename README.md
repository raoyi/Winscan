# Winscan 修复版

本地 Windows 应急响应信息与取证材料采集脚本。使用 Windows 自带命令和 Windows PowerShell 5.1，将原始材料保存到本地，供后续人工分析。

## 文件与运行

- `Winscan.ps1`：采集脚本，权限不足时请求管理员权限。
- `README.md`：功能列表和使用说明。

在脚本所在文件夹打开 Windows PowerShell 5.1，执行以下命令。权限不足时脚本会请求管理员权限；也可以先以管理员身份打开 PowerShell。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Winscan.ps1
```

需要 Windows PowerShell 5.1；64 位 Windows 应使用 64 位 PowerShell，避免选择标有“(x86)”的版本。

## 功能列表

### 系统、账户与软件

- 操作系统版本、架构、安装时间和上次启动时间。
- 主机型号、内存、域加入状态和当前登录用户。
- 系统补丁与磁盘卷信息。
- 本地账户、用户组和内置管理员组成员。
- 网络登录配置中的上次登录时间、登录次数和错误密码次数。
- 本地密码策略，以及已加入域的计算机的域密码策略。
- 本机共享列表与启动命令。
- 服务状态、启动方式、运行账户、可执行路径和进程 ID。
- 从卸载注册表枚举已安装软件，覆盖机器的 32/64 位视图及已加载用户的对应项。
- SecurityCenter2 注册的防病毒产品与 Defender 威胁检测记录。

### 进程、网络与防火墙

- 进程名称、PID、父 PID、可执行路径、创建时间、命令行和所属账户。
- TCP 连接及关联进程名称和命令行；进程已退出时保留连接信息，关联字段写为 `null`。
- UDP 端点与所属进程 ID。
- DNS 缓存、`netstat -ano` 后备输出与 `net use` 网络共享连接。
- 防火墙配置、规则及配置路径对应的日志文件。

### 计划任务、启动项与注册表线索

- 计划任务清单、操作、触发器和运行身份。
- 按任务路径导出 XML，并递归复制原始任务文件，保留子目录。
- 机器与已加载用户的 Run、RunOnce、RunServices、RunServicesOnce 和策略启动项。
- 用户启动目录与公共启动目录中的文件。
- LSA、安全包、WDigest 配置与远程桌面配置。
- Winlogon、用户登录脚本、Windows Load、屏幕保护程序配置。
- AppInit_DLLs、AppCertDlls、映像执行选项（IFEO）与 SilentProcessExit。
- EXE 文件关联、COM 注册信息和相应的 32 位视图。
- 自定义 Shim 注册表项、已安装 SDB 信息和自定义 Shim 文件。
- 安全模式启动配置、事件日志服务配置与计划任务缓存。
- Sysinternals 相关配置与剪贴板历史记录开关。

### 用户历史与缓存

- RDP 服务器连接历史等注册表信息。
- Windows PowerShell 与 PowerShell 的默认 PSReadLine 命令历史文件。
- IE 地址栏历史、资源管理器地址栏历史和“运行”历史。
- Windows Recent 与 Office Recent 文件。
- 各用户配置目录中的 Cryptnet URL 缓存。
- 已加载用户注册表中的 MUICache。

### 日志与取证材料

- 通过事件日志服务导出 System、Application 和 Security 日志。
- 导出存在的 Defender、TaskScheduler、SMBServer、Windows PowerShell、PowerShellCore 和 Sysmon 日志。
- 导出存在的远程桌面连接管理器与本地会话管理器日志。
- 导出 SYSTEM、SAM 和 SECURITY 注册表 hive，可通过参数关闭。
- 采集 BAM 注册表信息、ShimCache 查询结果及注册表导出文件。
- 递归复制 Prefetch 文件。
- 通过临时 VSS 快照复制 SRUM 数据库及同目录日志，可通过参数关闭。

### 输出与完整性检查

- 每次运行创建独立结果目录，避免覆盖之前的结果。
- 用 JSON/CSV 保存结构化数据，避免表格格式截断长命令行。
- 记录成功、失败、跳过和部分失败状态，保存原生命令诊断输出。
- 生成 HTML 状态概览和采集元数据。
- 对输出文件生成 SHA-256 清单，包含相对路径、文件长度和哈希状态。

## 输出位置与文件

默认在脚本所在目录创建 `Winscan_计算机名_时间_随机标识` 文件夹。相对输出路径按 PowerShell 当前目录解析。

| 文件或目录 | 内容 |
| --- | --- |
| `out.html` | 采集状态概览 |
| `collection_log.csv` | 每项状态及错误、跳过原因 |
| `metadata.json` | 主机、采集账户、UTC 时间、脚本哈希、选项与覆盖范围 |
| `SHA256SUMS.csv` | 输出文件的 SHA-256、相对路径、长度与哈希状态；不包含清单自身 |
| `data/` | 系统、进程、网络、服务、软件等 JSON/CSV 和命令输出 |
| `registry/` | 注册表原始查询结果与 ShimCache 导出 |
| `eventlog/` | 导出的事件日志与防火墙日志 |
| `schtasks/` | 保留子目录的原始任务文件及任务 XML |
| `users/` | 按用户 SID 保存的历史、Recent、启动目录和 Cryptnet 缓存 |
| `Prefetch/` | Prefetch 文件 |
| `hive/` | SYSTEM、SAM、SECURITY hive |
| `SRUM/` | 快照中的 SRUM 数据库与同目录日志 |

## 可选参数

| 参数 | 作用 |
| --- | --- |
| `-OutputRoot "D:\采集结果"` | 指定结果目录的父目录 |
| `-SkipSensitiveHives` | 不导出 SYSTEM、SAM、SECURITY hive |
| `-SkipSrum` | 不创建 SRUM 临时 VSS 快照 |
| `-NoElevation` | 不请求提权；权限不足时直接报错 |

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Winscan.ps1 -SkipSensitiveHives -SkipSrum
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Winscan.ps1 -OutputRoot "D:\采集结果"
```

## 修复内容

- 以 CIM 取代 WMIC，移除对已弃用 WMIC 可执行文件的依赖。
- 执行实际 PowerShell 查询，修复原脚本只输出命令字符串的问题。
- 从卸载注册表枚举软件，避免 Win32_Product 触发 MSI 一致性检查或修复。
- 通过 `wevtutil epl` 导出活动 EVTX，避免直接复制被占用的日志文件。
- SRUM 使用临时 VSS 快照；复制完成或失败后，只清理本次创建的快照。
- 计划任务递归采集并导出 XML，修正路径引号和注册表路径错误。
- 管理员组按固定 SID 查询，兼容不同系统语言；用户数据按 SID 区分。
- 保存原生命令标准错误输出，按退出码判断结果，防止启动错误复用旧退出码。
- 文件访问错误仅影响当前采集项；拒绝将递归复制目标放在源目录内部。
- 增加状态记录、采集元数据和 SHA-256 清单。

## 实际能力与限制

- 脚本采集原始材料，不自动判断恶意行为。AppCertDlls、COM 等注册表记录仅是线索，不代表已检测到进程注入或劫持。
- RDP 项是连接历史等信息，不读取已保存密码。
- 已安装软件清单不覆盖所有便携软件和商店应用。补丁、登录历史等信息受对应 Windows 数据源的覆盖范围限制。
- 只查询已加载用户 hive，不主动加载离线 hive；用户文件则按可访问的配置目录采集。
- SecurityCenter2、Defender、Sysmon 等组件可能不存在；缺失或查询失败会记录在结果中。
- 部分文件可能无法访问。请检查 `collection_log.csv` 和 `SHA256SUMS.csv`，脚本结束不代表全部采集成功。
- VSS 会临时创建快照；VSS 不可用时记录失败，不停止服务或强行复制锁定数据库。SRUM 是时间点副本，解析时可能需要 ESE 恢复。
- 采集会产生进程、日志、文件和缓存等痕迹，不等同于离线磁盘镜像取证。
- SAM、SECURITY、SYSTEM、注册表和命令历史可能包含敏感信息，请限制结果目录访问权限。

## 验证状态与退出码

已通过 Windows PowerShell 5.1 语法检查、辅助函数验证、真实无害子进程的标准错误与退出码验证、模拟快照清理、模拟 Windows 数据下的完整采集流程及输出哈希检查。临时验证脚本、模拟数据和独立验证报告已清理。

真实主机的完整采集、UAC 提权和真实 VSS 快照操作尚未验证。

| 退出码 | 含义 |
| --- | --- |
| `0` | 未记录错误 |
| `2` | 部分采集或哈希失败 |
| 其他非零值 | 启动或未处理错误 |

不存在的可选文件或注册表项记为 `SKIPPED`；查询失败记为 `ERROR`；子项失败时父项可记为 `PARTIAL`。

## 来源

参考仓库：[raoyi/Winscan](https://github.com/raoyi/Winscan)，参考提交 `fb23c881d6f1ac239ca8eb9db5278e141594c1a2`。

本目录版本为修改后的实现，并非上游官方发布。
