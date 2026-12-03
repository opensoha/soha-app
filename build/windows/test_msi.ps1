# Run on the disposable Windows amd64 CI runner after the NSIS smoke check.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'OpenSoha\Soha'
$first = (Get-Item -LiteralPath 'bin/soha-app-amd64-installer.msi').FullName
$fixture = Join-Path $env:RUNNER_TEMP "soha-msi-smoke-$([Guid]::NewGuid().ToString('N'))"
$second = Join-Path $fixture 'soha-app-amd64-installer.msi'
$preset = 'https://msi-ci.example.invalid'

function Invoke-Msi([string] $operation, [string] $package, [string] $label, [string] $server = '') {
    $log = Join-Path $fixture "$label.log"
    $arguments = @($operation, ('"{0}"' -f $package), '/qn', '/norestart', '/L*v', ('"{0}"' -f $log))
    if ($server) { $arguments += ('SERVERURL="{0}"' -f $server) }
    $result = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $arguments -Wait -PassThru
    if ($result.ExitCode -ne 0 -and -not $label.StartsWith('cleanup')) {
        Write-Host "$label exited with $($result.ExitCode). MSI log $log"
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 75 | Write-Host }
    }
    return $result.ExitCode
}

function Get-InstalledDirectory {
    $service = Get-CimInstance Win32_Service -Filter "Name='SohaNetworkService'"
    if ($null -eq $service -or $service.StartMode -ne 'Auto' -or $service.State -ne 'Running') {
        throw 'MSI did not start the installed network service'
    }
    $image = $service.PathName.Trim('"')
    $directory = Split-Path -Parent $image
    if ((Split-Path -Parent $directory) -ine (Join-Path $root 'versions')) {
        throw 'MSI did not activate a managed payload'
    }
    $state = & $image install-check
    if ($LASTEXITCODE -ne 0 -or ($state | ConvertFrom-Json).state -ne 'awaiting_enrollment') {
        throw 'MSI service bootstrap did not reach readiness'
    }
    if ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SohaNetworkService').DelayedAutostart -ne 1) {
        throw 'MSI service start is not delayed automatic'
    }
    if ((Get-Content -Raw -LiteralPath (Join-Path $directory 'app-server-url.txt')).Trim() -cne $preset) {
        throw 'MSI preset was not installed or retained'
    }
    return $directory
}

if ($null -ne (Get-CimInstance Win32_Service -Filter "Name='SohaNetworkService'")) {
    throw 'A Soha service already exists on this runner'
}
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    foreach ($binary in @('soha-app.exe', 'soha-app-service.exe', 'windows-components-amd64')) {
        Copy-Item -LiteralPath (Join-Path 'bin' $binary) -Destination $fixture -Recurse
    }
    $base = [Version] ((Get-Content -Raw build/windows/info.json | ConvertFrom-Json).fixed.file_version)
    $next = '{0}.{1}.{2}-test.0' -f $base.Major, $base.Minor, ($base.Build + 1)
    python build/windows/package_nsis.py package-msi amd64 --version $next --bin-dir $fixture --signing-status NotSigned
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build the major upgrade fixture' }

    if ((Invoke-Msi '/i' $first 'initial' $preset) -ne 0) { throw 'MSI install failed' }
    $previous = Get-InstalledDirectory
    if (-not (Test-Path -LiteralPath (Join-Path $root 'msi-active.json'))) { throw 'MSI did not record its installation channel' }

    if ((Invoke-Msi '/i' $second 'invalid-server' 'javascript:invalid') -eq 0) { throw 'MSI accepted an invalid SERVERURL' }
    if ((Get-InstalledDirectory) -ne $previous) { throw 'Failed major upgrade did not preserve the original service' }

    $nsis = (Get-Item -LiteralPath 'bin/soha-app-amd64-installer.exe').FullName
    $wrongChannel = Start-Process -FilePath $nsis -ArgumentList '/S' -Wait -PassThru
    if ($wrongChannel.ExitCode -eq 0 -or (Get-InstalledDirectory) -ne $previous) {
        throw 'NSIS took ownership of an MSI installation'
    }

    if ((Invoke-Msi '/i' $second 'upgrade') -ne 0) { throw 'MSI major upgrade failed' }
    $current = Get-InstalledDirectory
    if ($previous -eq $current -or -not (Test-Path -LiteralPath $previous)) {
        throw 'MSI major upgrade did not activate a new payload with the old payload retained'
    }
    if ((Invoke-Msi '/x' $second 'uninstall') -ne 0) { throw 'MSI uninstall failed' }
    if ((Test-Path -LiteralPath $current) -or (Test-Path -LiteralPath $previous) -or
        (Test-Path -LiteralPath (Join-Path $root 'msi-active.json')) -or
        $null -ne (Get-CimInstance Win32_Service -Filter "Name='SohaNetworkService'")) {
        throw 'MSI uninstall left an active payload, installation channel, or service'
    }
} finally {
    foreach ($package in @($second, $first)) {
        if (Test-Path -LiteralPath $package) {
            $status = Invoke-Msi '/x' $package "cleanup-$([Guid]::NewGuid().ToString('N'))"
            if ($status -notin @(0, 1605, 1614)) { Write-Warning "MSI cleanup exited with $status" }
        }
    }
}
