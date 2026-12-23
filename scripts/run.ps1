#!/usr/bin/env pwsh
#requires -Version 5.1
<#
    Start the JWT lab on the PHP built-in server (no Docker required).

    Usage:  ./scripts/run.ps1
            $env:LAB_PORT = 9000; ./scripts/run.ps1
#>
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$port = if ($env:LAB_PORT) { $env:LAB_PORT } else { '8085' }

Write-Host ""
Write-Host "  Aegis Lab 05 - JWT alg:none Bypass (Cobalt Console)" -ForegroundColor Yellow
Write-Host "  URL       : http://127.0.0.1:$port" -ForegroundColor Cyan
Write-Host "  Rotate    : php scripts/reset.php" -ForegroundColor DarkGray
Write-Host "  Stop      : Ctrl+C" -ForegroundColor DarkGray
Write-Host ""

Set-Location $root
php -d display_errors=0 -d log_errors=1 -d opcache.enable=0 -S "127.0.0.1:$port" -t public
