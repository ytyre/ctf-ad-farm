# Live terminal view of the flag farm. Shows aggregate status only - never flags.
$ErrorActionPreference = "SilentlyContinue"
Set-Location (Split-Path -Parent $PSScriptRoot)
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
while ($true) {
    Clear-Host
    $rows = @()
    $journal = Join-Path (Get-Location) "team_state\submissions.jsonl"
    if (Test-Path $journal) {
        foreach ($line in [IO.File]::ReadLines($journal)) {
            try { $rows += ($line | ConvertFrom-Json) } catch {}
        }
    }
    $real = @($rows | Where-Object { -not ($_.target -and $_.target -match '^local@') })
    $accepted = @($real | Where-Object { $_.status -eq 'accepted' })
    $uniqueAccepted = @($accepted | ForEach-Object { $_.flag } | Sort-Object -Unique).Count
    $rejected = @($real | Where-Object { $_.status -eq 'rejected' })
    $farm = @(Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -match 'farm farm' })
    $now = Get-Date -Format 'HH:mm:ss'
    $state = if ($farm.Count -gt 0) { "RUNNING (pid=$($farm | Select-Object -First 1 -ExpandProperty ProcessId))" } else { "NOT RUNNING" }
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host " LIVE FLAG FARM  |  $now  |  $state" -ForegroundColor Cyan
    Write-Host "================================================================" -ForegroundColor Cyan
    Write-Host " ACCEPTED unique flags : " -NoNewline; Write-Host $uniqueAccepted -ForegroundColor Green
    Write-Host " REJECTED records      : " -NoNewline; Write-Host $rejected.Count -ForegroundColor Yellow
    Write-Host ""
    $services = @($accepted | Group-Object service | Sort-Object Name)
    if ($services.Count -eq 0) { Write-Host " Accepted by service : -" }
    else {
        Write-Host " Accepted by service:"
        foreach ($g in $services) {
            $u = @($g.Group | ForEach-Object { $_.flag } | Sort-Object -Unique).Count
            $targets = @($g.Group | ForEach-Object { $_.target } | Sort-Object -Unique)
            Write-Host ("   {0,-12} unique={1,-4} targets={2}" -f $g.Name, $u, ($targets -join ', ')) -ForegroundColor Green
        }
    }
    Write-Host ""
    Write-Host " Last 6 terminal events:"
    foreach ($r in @($real | Select-Object -Last 6)) {
        $color = if ($r.status -eq 'accepted') { 'Green' } else { 'DarkYellow' }
        Write-Host ("   {0,-8} {1,-12} {2}" -f $r.status, $r.service, $r.target) -ForegroundColor $color
    }
    Write-Host ""
    Write-Host " Output updates every 5 seconds. Press Ctrl+C in this terminal to stop the monitor." -ForegroundColor DarkGray
    Write-Host " (Stopping the monitor does NOT stop the flag farm itself.)" -ForegroundColor DarkGray
    Start-Sleep -Seconds 5
}
