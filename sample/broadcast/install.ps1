# Builds the OBS plugin with Docker and installs it for this PC. Close OBS first.
#
#   powershell -ExecutionPolicy Bypass -File sample\broadcast\install.ps1
#
# Remove with -Uninstall. ASCII only: Windows PowerShell 5.1 misreads UTF-8 without a BOM.
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'

$plugin = Join-Path $env:ProgramData 'obs-studio\plugins\apus-broadcast'
$settings = Join-Path $env:APPDATA 'obs-studio\plugin_config\apus-broadcast'
$config = Join-Path $settings 'config.json'

if (Get-Process obs64 -ErrorAction SilentlyContinue) { throw 'Close OBS first.' }

if ($Uninstall) {
    foreach ($folder in $plugin, $settings) {
        if (Test-Path $folder) { Remove-Item -Recurse -Force $folder }
    }
    Write-Host 'Removed.'
    return
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$bin = Join-Path $plugin 'bin\64bit'
New-Item -ItemType Directory -Force $bin, $settings | Out-Null
docker build -f (Join-Path $root 'sample\broadcast\plugin\Dockerfile') --target windows --output $bin $root
if ($LASTEXITCODE -ne 0) { throw 'The plugin did not build.' }

# Keep a config the user has edited.
if (-not (Test-Path $config)) {
    $json = [ordered]@{
        connection    = Join-Path $PSScriptRoot 'private\publish.json'
        video_encoder = 'obs_x264'
        video_bitrate = 6000
        audio_bitrate = 160
    } | ConvertTo-Json
    [IO.File]::WriteAllText($config, $json)
}
Write-Host "Installed: $bin"
Write-Host "Settings:  $config"
