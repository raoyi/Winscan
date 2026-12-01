#Requires -Version 5.1
<#
运行示例：
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\AdminElevationDemo.ps1

此脚本只演示权限检查和 UAC 提权，不修改系统配置。
#>
[CmdletBinding()]
param(
    # 提权后传入这个参数，防止因权限检查异常而重复启动。
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'

# 1. 检查当前进程的访问令牌是否具有管理员权限。
#    属于管理员组，不代表当前进程已经以管理员权限运行。
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "当前账户：$($identity.Name)"
Write-Host "进程 ID：$PID"
Write-Host "是否以管理员权限运行：$isAdmin"

if ($isAdmin) {
    Write-Host '已获得管理员权限，无需再次提权。' -ForegroundColor Green
    if ($Elevated) {
        # 演示窗口保持打开，方便查看提权后的账户和权限。
        $null = Read-Host '按 Enter 关闭演示窗口'
    }
    exit 0
}

if ($Elevated) {
    Write-Error '提权后仍未获得管理员权限，停止演示。'
    exit 1
}

# 2. 选择 Windows 自带的 PowerShell；32 位进程使用 Sysnative 访问 64 位版本。
$powerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$nativePowerShell = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
if (Test-Path -LiteralPath $nativePowerShell) {
    $powerShellExe = $nativePowerShell
}

# 3. 在新的管理员进程中运行本脚本。引号支持脚本路径中包含空格或中文。
$launchArguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Elevated' -f $PSCommandPath
Write-Host '即将请求管理员权限。请在 Windows UAC 提示中确认或输入管理员凭据。'

try {
    # 关键是 -Verb RunAs：由 Windows 发起提权，而非绕过 UAC。
    # 此处明确展示演示窗口，供用户查看和控制。
    # -Wait 等待新进程结束；-PassThru 返回进程对象，方便读取退出码。
    $child = Start-Process -FilePath $powerShellExe -ArgumentList $launchArguments -Verb RunAs -WindowStyle Normal -Wait -PassThru
    Write-Host "管理员演示进程已结束，退出码：$($child.ExitCode)"
    exit $child.ExitCode
} catch {
    Write-Host "未完成提权（可能取消了 UAC 提示）：$($_.Exception.Message)" -ForegroundColor Yellow
    exit 1
}
