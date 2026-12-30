$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path

$HubUrl = "https://cf-opt-oracle.fwqaaq.com"
$NodeId = ""
$NodeName = ""
$Domain = ""
$BaseDomain = ""
$Mode = "auto"
$TunnelName = ""
$Port = 18099
$DnsPort = 18053
$LanIp = ""
$ProxyUrl = ""
$BinPath = ""
$InstallService = $true
$DryRun = $false

function Show-Usage {
    @'
cf-tunnel-kit 多节点一键接入脚本 (Windows PowerShell)

用法:
  powershell -ExecutionPolicy Bypass -File scripts/join-hub.ps1 [选项]

选项:
  --hub <URL>           总控 Hub 地址 (默认: https://cf-opt-oracle.fwqaaq.com)
  --node-id <ID>        节点唯一 ID，仅允许字母/数字/._- (默认: 本机计算机名)
  --name <名称>         面板显示名称 (默认: 同 --node-id)
  --domain <域名>       本节点独立管理域名，如 cf-opt-win.fwqaaq.com (也可填根域名自动拼接 cf-opt-<id>)
  --base-domain <域名>  显式指定 Cloudflare 根域名 (默认从 --domain 或 --hub 自动推导)
  --mode <模式>         运行模式: auto | native | docker (默认: auto)
  --tunnel <名称>       自定义隧道名称 (默认 win-tunnel，幂等重跑时保留已有配置)
  --port <端口>         控制台本地端口 (默认: 18099)
  --dns-port <端口>     内置优选 DNS UDP 端口 (默认: 18053)
  --lan-ip <IP>         本机局域网 IP (默认自动探测)
  --proxy <URL>         下载二进制时使用的 HTTP 代理 (如 http://127.0.0.1:7890)
  --bin <路径>          显式指定 cf-opt.exe 二进制路径 (默认自动查找或下载)
  --no-service          仅安装配置，不注册/启动 Windows 计划任务
  --dry-run             仅校验参数并输出接入 JSON / curl 示例，不修改本机文件
  -h, --help            显示此帮助信息

示例:
  powershell -ExecutionPolicy Bypass -File scripts/join-hub.ps1 `
    --hub https://cf-opt-oracle.fwqaaq.com `
    --node-id win `
    --name "Windows PC" `
    --domain cf-opt-win.fwqaaq.com
'@ | Write-Output
}

function Fail-WithHint {
    param(
        [string]$Message,
        [string]$Hint = ""
    )
    [Console]::Error.WriteLine("ERROR: $Message")
    if ($Hint) {
        [Console]::Error.WriteLine("提示: $Hint")
    }
    exit 1
}

function Read-KvFile {
    param(
        [string]$Path,
        [string]$Key
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        return ""
    }
    foreach ($line in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) {
            continue
        }
        $idx = $trimmed.IndexOf("=")
        if ($idx -gt 0) {
            $k = $trimmed.Substring(0, $idx).Trim()
            if ($k -eq $Key) {
                return $trimmed.Substring($idx + 1).Trim()
            }
        }
    }
    return ""
}

function Derive-RootDomain {
    param([string]$Hostname)
    $h = $Hostname.Trim().ToLowerInvariant()
    $parts = $h.Split(".") | Where-Object { $_ -ne "" }
    if ($parts.Count -ge 3) {
        return ($parts[1..($parts.Count - 1)] -join ".")
    }
    if ($parts.Count -eq 2) {
        return $h
    }
    return ""
}

function Sanitize-NodeId {
    param([string]$Raw)
    $s = $Raw.Trim().ToLowerInvariant()
    $s = [Regex]::Replace($s, "[^a-z0-9_.-]+", "-")
    $s = [Regex]::Replace($s, "^[^a-z0-9]+", "")
    $s = [Regex]::Replace($s, "[-.]+$", "")
    if ($s.Length -gt 64) {
        $s = $s.Substring(0, 64)
    }
    return $s
}

function Resolve-WinArch {
    $raw = [string]$env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $raw = [string]$env:PROCESSOR_ARCHITEW6432
    }
    switch ($raw.Trim().ToUpperInvariant()) {
        "ARM64" { return "arm64" }
        "AMD64" { return "amd64" }
        "X86_64" { return "amd64" }
        default { return "amd64" }
    }
}

function Resolve-CfOptBinary {
    param(
        [string]$ExplicitBin,
        [string]$RepoRoot,
        [string]$ArchName,
        [string]$Proxy
    )
    if ($ExplicitBin) {
        if (-not (Test-Path -LiteralPath $ExplicitBin)) {
            Fail-WithHint "指定的 --bin 不存在: $ExplicitBin"
        }
        return (Resolve-Path -LiteralPath $ExplicitBin).Path
    }

    $candidates = @(
        (Join-Path $RepoRoot "build\cf-opt.exe"),
        (Join-Path $RepoRoot "dist\cf-opt-windows-$ArchName.exe")
    )
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath $cand) {
            return $cand
        }
    }

    $cmd = Get-Command cf-opt -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) {
        return $cmd.Source
    }

    $releaseBase = $env:CF_OPT_RELEASE_BASE
    if (-not $releaseBase) {
        $releaseBase = "https://github.com/fwqaaq/cf-tunnel-kit/releases/latest/download"
    }
    $releaseBase = $releaseBase.TrimEnd("/")
    $assetName = "cf-opt-windows-$ArchName.exe"
    $downloadUrl = "$releaseBase/$assetName"
    $buildDir = Join-Path $RepoRoot "build"
    if (-not (Test-Path -LiteralPath $buildDir)) {
        New-Item -ItemType Directory -Path $buildDir -Force | Out-Null
    }
    $targetBin = Join-Path $buildDir "cf-opt.exe"
    $tmpBin = "$targetBin.tmp.$PID"

    Write-Output "==> 本地未找到 cf-opt.exe，正在从 $downloadUrl 下载..."
    try {
        $reqArgs = @{
            Uri = $downloadUrl
            OutFile = $tmpBin
            UseBasicParsing = $true
        }
        if ($Proxy) {
            $reqArgs["Proxy"] = $Proxy
        }
        Invoke-WebRequest @reqArgs
        Move-Item -LiteralPath $tmpBin -Destination $targetBin -Force
        return $targetBin
    } catch {
        if (Test-Path -LiteralPath $tmpBin) {
            Remove-Item -LiteralPath $tmpBin -Force -ErrorAction SilentlyContinue
        }
        Fail-WithHint "下载 cf-opt.exe 失败: $downloadUrl ($($_.Exception.Message))" "若网络受限可追加 --proxy http://127.0.0.1:7890，或手动放入 build\cf-opt.exe"
    }
}

$i = 0
while ($i -lt $args.Count) {
    $arg = [string]$args[$i]
    $key = $arg
    $inlineVal = $null
    $hasInline = $false
    if ($arg.Contains("=")) {
        $eqIdx = $arg.IndexOf("=")
        $key = $arg.Substring(0, $eqIdx)
        $inlineVal = $arg.Substring($eqIdx + 1)
        $hasInline = $true
    }
    $normKey = $key.ToLowerInvariant()

    function Get-NextVal {
        param([string]$FlagName)
        if ($hasInline) {
            return $inlineVal
        }
        if ($script:i + 1 -ge $args.Count) {
            Fail-WithHint "$FlagName 缺少参数值" "运行 --help 查看用法"
        }
        $script:i++
        return [string]$args[$script:i]
    }

    switch ($normKey) {
        { $_ -in @("--hub", "-hub") } { $HubUrl = Get-NextVal $key }
        { $_ -in @("--node-id", "-nodeid", "-node-id") } { $NodeId = Get-NextVal $key }
        { $_ -in @("--name", "-name") } { $NodeName = Get-NextVal $key }
        { $_ -in @("--domain", "-domain") } { $Domain = Get-NextVal $key }
        { $_ -in @("--base-domain", "-basedomain", "-base-domain") } { $BaseDomain = Get-NextVal $key }
        { $_ -in @("--mode", "-mode") } { $Mode = (Get-NextVal $key).ToLowerInvariant() }
        { $_ -in @("--tunnel", "-tunnel") } { $TunnelName = Get-NextVal $key }
        { $_ -in @("--port", "-port") } { $Port = [int](Get-NextVal $key) }
        { $_ -in @("--dns-port", "-dnsport", "-dns-port") } { $DnsPort = [int](Get-NextVal $key) }
        { $_ -in @("--lan-ip", "-lanip", "-lan-ip") } { $LanIp = Get-NextVal $key }
        { $_ -in @("--proxy", "-proxy") } { $ProxyUrl = Get-NextVal $key }
        { $_ -in @("--bin", "-bin") } { $BinPath = Get-NextVal $key }
        { $_ -in @("--no-service", "-noservice", "-no-service") } { $InstallService = $false }
        { $_ -in @("--dry-run", "-dryrun", "-dry-run") } { $DryRun = $true }
        { $_ -in @("-h", "--help", "-help", "-?") } { Show-Usage; exit 0 }
        default { Fail-WithHint "未知参数: $arg" "运行 --help 查看可用参数" }
    }
    $i++
}

$HubUrl = $HubUrl.Trim().TrimEnd("/")
if ($HubUrl -notmatch "^https?://") {
    Fail-WithHint "无效的 --hub 地址: $HubUrl" "请提供完整 http:// 或 https:// URL，例如 https://cf-opt-oracle.fwqaaq.com"
}

if ($Mode -notin @("auto", "native", "docker")) {
    Fail-WithHint "无效的 --mode: $Mode" "可选值为 auto、native 或 docker"
}

if (-not $NodeId) {
    $rawHost = $env:COMPUTERNAME
    if (-not $rawHost) { $rawHost = [System.Net.Dns]::GetHostName() }
    $NodeId = Sanitize-NodeId $rawHost
    if (-not $NodeId) { $NodeId = "win" }
}

if ($NodeId -notmatch "^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$") {
    Fail-WithHint "无效的 --node-id: $NodeId" "仅允许字母、数字、点、下划线和连字符，且需以字母或数字开头（1-64位）"
}

if (-not $NodeName) {
    $NodeName = $NodeId
}

$EnvFile = Join-Path $RootDir ".env"
$AuthFile = Join-Path $RootDir "optimizer\state\auth.env"

$Domain = $Domain.Trim().ToLowerInvariant()
$BaseDomain = $BaseDomain.Trim().ToLowerInvariant()

if (-not $BaseDomain -and (Test-Path -LiteralPath $EnvFile)) {
    $BaseDomain = (Read-KvFile $EnvFile "CF_OPT_BASE_DOMAIN").ToLowerInvariant()
}

$MgmtHost = ""
if (-not $Domain) {
    if (-not $BaseDomain) {
        try {
            $hubUri = [System.Uri]$HubUrl
            $BaseDomain = Derive-RootDomain $hubUri.Host
        } catch {}
    }
    if (-not $BaseDomain) {
        Fail-WithHint "无法推导默认管理域名，请显式传入 --domain" "示例: --domain cf-opt-$NodeId.example.com"
    }
    $MgmtHost = "cf-opt-$NodeId.$BaseDomain"
} else {
    $dotCount = ($Domain.ToCharArray() | Where-Object { $_ -eq "." }).Count
    if ($dotCount -ge 2) {
        $MgmtHost = $Domain
        if (-not $BaseDomain) {
            $BaseDomain = Derive-RootDomain $Domain
        }
    } elseif ($dotCount -eq 1) {
        if (-not $BaseDomain) {
            $BaseDomain = $Domain
        }
        $MgmtHost = "cf-opt-$NodeId.$BaseDomain"
    } else {
        Fail-WithHint "无效的 --domain: $Domain" "请传入完整域名（如 cf-opt-$NodeId.fwqaaq.com）或根域名（如 fwqaaq.com）"
    }
}

if (-not $BaseDomain) {
    Fail-WithHint "无法确定 Cloudflare 根域名" "请追加 --base-domain <根域名>"
}

$EffectiveRuntime = if ($Mode -eq "auto") {
    $prevRt = Read-KvFile $EnvFile "CF_OPT_RUNTIME"
    if ($prevRt -in @("native", "docker")) { $prevRt } else { "native" }
} else {
    $Mode
}

$ArchName = Resolve-WinArch
$PublicUrl = "https://$MgmtHost"
Write-Output "==> [1/5] 检测平台与参数: windows/$env:PROCESSOR_ARCHITECTURE | node_id=$NodeId | mgmt=$MgmtHost | hub=$HubUrl"

if ($DryRun) {
    Write-Output "==> [2/5] Dry-run 模式: 跳过安装与文件写入"
    $HubSecret = Read-KvFile $AuthFile "CF_OPT_HUB_SECRET"
    if (-not $HubSecret) {
        $HubSecret = "<dry-run-generated-CF_OPT_HUB_SECRET>"
    }
} else {
    Write-Output "==> [2/5] 查找或获取 cf-opt.exe 静态二进制..."
    $CfOptBin = Resolve-CfOptBinary -ExplicitBin $BinPath -RepoRoot $RootDir -ArchName $ArchName -Proxy $ProxyUrl

    if ((Test-Path -LiteralPath $EnvFile) -or (Test-Path -LiteralPath $AuthFile)) {
        Write-Output "==> [3/5] 检测到已有节点配置，将以幂等模式保留路由与密钥并补齐 Hub 心跳..."
    } else {
        Write-Output "==> [3/5] 首次接入，将通过 cf-opt.exe install 完成二进制下载、隧道授权与服务初始化..."
    }

    Write-Output "==> [4/5] 执行 $CfOptBin install..."
    $InstallArgs = @(
        "install",
        "--root", $RootDir,
        "--step", "all",
        "--mode", $Mode,
        "--domain", $BaseDomain,
        "--mgmt-sub", $MgmtHost,
        "--hub-url", $HubUrl,
        "--node-id", $NodeId,
        "--port", "$Port",
        "--dns-port", "$DnsPort",
        "--non-interactive",
        "--preserve-existing"
    )
    if ($TunnelName) { $InstallArgs += @("--tunnel", $TunnelName) }
    if ($LanIp) { $InstallArgs += @("--lan-ip", $LanIp) }
    if ($ProxyUrl) { $InstallArgs += @("--proxy", $ProxyUrl) }
    if ($InstallService) { $InstallArgs += "--install-service" }

    & $CfOptBin @InstallArgs
    if ($LASTEXITCODE -ne 0) {
        Fail-WithHint "cf-opt.exe install 执行失败 (code=$LASTEXITCODE)" "若因网络或 Cloudflare 授权中断，可追加 --proxy 或先手动运行 $CfOptBin install --step login 后重跑本脚本（幂等安全）"
    }

    if (Test-Path -LiteralPath $EnvFile) {
        $actualRt = Read-KvFile $EnvFile "CF_OPT_RUNTIME"
        if ($actualRt) { $EffectiveRuntime = $actualRt }
        $actualBd = Read-KvFile $EnvFile "CF_OPT_BASE_DOMAIN"
        if ($actualBd) { $BaseDomain = $actualBd }
    }

    $HubSecret = Read-KvFile $AuthFile "CF_OPT_HUB_SECRET"
    if (-not $HubSecret) {
        Fail-WithHint "未能从 $AuthFile 读取 CF_OPT_HUB_SECRET" "请检查 optimizer/state/auth.env 或重跑 $CfOptBin install"
    }
}

Write-Output "==> [5/5] 生成总控面板导入 JSON 与 curl 注册示例..."

$NodeObj = [ordered]@{
    id = $NodeId
    name = $NodeName
    mode = "remote"
    public_url = $PublicUrl
    secret = $HubSecret
    management_hosts = @($MgmtHost)
}

$NodePretty = $NodeObj | ConvertTo-Json -Depth 4
$NodeCompact = $NodeObj | ConvertTo-Json -Depth 4 -Compress

$SummaryObj = [ordered]@{
    ok = $true
    dry_run = $DryRun
    node_id = $NodeId
    name = $NodeName
    hub_url = $HubUrl
    public_url = $PublicUrl
    base_domain = $BaseDomain
    runtime = $EffectiveRuntime
    node = $NodeObj
}
$SummaryLine = $SummaryObj | ConvertTo-Json -Depth 5 -Compress

Write-Output ""
Write-Output "==================== 可粘贴到总控面板的节点 JSON ===================="
Write-Output $NodePretty
Write-Output "===================================================================="
Write-Output ""
Write-Output "==================== curl 注册命令示例 ============================="
Write-Output "curl -fsS -X POST `"$HubUrl/api/hub/nodes/upsert`" ``"
Write-Output "  -H `"Authorization: Bearer <HUB_ADMIN_TOKEN>`" ``"
Write-Output "  -H `"Content-Type: application/json`" ``"
Write-Output "  -d '$NodeCompact'"
Write-Output "===================================================================="
Write-Output ""
Write-Output $SummaryLine
