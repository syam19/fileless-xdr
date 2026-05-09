# Enterprise-grade PowerShell Script Block Collector (Event ID 4104)
# Fileless-XDR Phase 3 – Windows

$LogName = "Microsoft-Windows-PowerShell/Operational"
$LastTime = (Get-Date).AddSeconds(-5)

while ($true) {

    Get-WinEvent -FilterHashtable @{
        LogName = $LogName
        Id      = 4104
        StartTime = $LastTime
    } | ForEach-Object {

        $scriptBlock = $_.Properties[2].Value

        $evt = @{
            source = "windows-powershell"
            type   = "powershell"
            pid    = $_.ProcessId
            image  = "powershell.exe"
            cmdline = $scriptBlock
            timestamp = [int][double]($_.TimeCreated.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds

            # Behavioral hints
            encoded = ($scriptBlock -match "EncodedCommand")
            net_download = ($scriptBlock -match "http://|https://")
            wmi_exec = ($scriptBlock -match "wmic")
            persistence = ($scriptBlock -match "Run\\|schtasks")
            lolbins = ($scriptBlock -match "rundll32|mshta|regsvr32")

            rwx_regions = 0
            unbacked_exec_pages = 1
        }

        $evt | ConvertTo-Json -Compress
    }

    $LastTime = Get-Date
    Start-Sleep -Seconds 2
}
