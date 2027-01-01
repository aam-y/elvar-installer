# Elvar's installer for Windows. One line, in PowerShell:
#
#     irm https://get.elvarsystems.co.uk/install.ps1 | iex
#
# With options (piped to iex a script takes none, so this form runs it as a script block):
#
#     & ([scriptblock]::Create((irm https://get.elvarsystems.co.uk/install.ps1))) -Org <slug>
#     ... -DryRun     say what would happen; change nothing
#     ... -ExitCode   for a setup that runs the file itself (powershell -File install.ps1): end with a
#                     non-zero exit code when the install did not finish. Never with `iex`.
#     ... -Uninstall  take every Elvar MCP entry and the CLI out (the token is kept);
#                     with -RemoveBackups, the config backups Elvar made too
#
# or set $env:ELVAR_ORG, $env:ELVAR_DRY_RUN = '1' or $env:ELVAR_UNINSTALL = '1' before the one line.
# Until get.elvarsystems.co.uk is pointed at the console, the same file is served at
# https://app.elvarsystems.co.uk/install.ps1; its SHA-256 is beside it (install.ps1.sha256).
#
# What it does, as get.sh does on macOS and Linux:
#   1. fetches the files listed below from the same origin's /install-files/ (never from a branch), each checked against the SHA-256 pinned below; one
#      mismatch and nothing is installed. The origin must be https (loopback http for tests);
#   2. puts them in %USERPROFILE%\.elvar\lib\elvar, the CLI at %USERPROFILE%\.elvar\bin\elvar.ps1
#      with elvar.cmd beside it, each folder limited to this user, and adds that bin folder to
#      this user's PATH;
#   3. runs `elvar setup`: the device-code sign-in (the approval page opens in the browser; a
#      person approves it in the console), then every agent tool found is wired or reported:
#      Cursor, Codex CLI, Gemini CLI and Claude Desktop get the Elvar door as an MCP server, each
#      config backed up first, and Claude Code gets the hook that asks the door about each tool
#      call; a second run changes nothing.
#
# It never calls `exit`: piped to iex it runs in the person's own session, which must stay open.
# With -ExitCode a failed run ends in `throw`, which `powershell -File` turns into exit code 1.
# ASCII only: Windows PowerShell 5.1 reads a BOM-less file as ANSI.
param(
    [switch]$DryRun,
    [switch]$Uninstall,
    [string]$Org = '',
    [string]$Name = '',
    [string]$Url = '',
    [switch]$Replace,
    [switch]$NoBrowser,
    [switch]$NoConnect,
    [switch]$RemoveBackups,
    [string]$Origin = '',
    [switch]$ExitCode
)

# elvar-manifest: begin (written by mantle/hook/build_installer.py; never edit by hand)
$ElvarManifest = @'
9d1ada4d9f10ddff4a6595b6dfa8e1f9bbe9c5d1802e581830a91a4cadae4bd9  elvar.ps1
51009ed0518e2a951e9ef9f0296411c04849d4946c1801af6da7df6cdc0be3a5  elvar_agent_hook.py
f9d515f4187ba175fcce2a1dc84b4472a6fd15ba6d2ff4049c1084cb11fa5267  elvar_agent_hook.py_run.py
c28db943fe03729dc48d8465a7a7f2ba1ebbabeb32a0af70d1575010c0b2feec  elvar_hook_hold.py
47c3c74843a464258d59f8c9d138ce8c64d022f043cc2e527c0fd4f7aad7c054  elvar_wire.py
84def9d581cd1517b5177dedb61851995c478c76cddebd8c653c20d5a335be44  elvar_wire_edits.py
d7e0ad1edd0e1d4ddec49f74a69d4337b01bf91f26a5b4c6674527dc40824340  elvar_mcp_bridge.py
41c10fb4664141d749b28a0f2d22b18dfd2b066a268d33542488868abe88867e  elvar_update.py
6e95242428d502ce178fa77b3f0adfbb9b3785d7a626c386ab02f627fd64ea78  elvar_timer.py
b0b75772923038625e822891a465f417703e2f8a2db571666e3883e5b9415a66  update_trust.json
'@
# elvar-manifest: end

function Install-Elvar {
    param([switch]$DryRun, [switch]$Uninstall, [string]$Org, [string]$Name, [string]$Url,
        [switch]$Replace, [switch]$NoBrowser, [switch]$NoConnect, [switch]$RemoveBackups,
        [string]$Origin)
    $ErrorActionPreference = 'Stop'
    $script:ElvarFinished = $false
    if (-not $Origin) { $Origin = if ($env:ELVAR_INSTALL_ORIGIN) { $env:ELVAR_INSTALL_ORIGIN } else { 'https://app.elvarsystems.co.uk' } }
    if (-not $Org -and $env:ELVAR_ORG) { $Org = $env:ELVAR_ORG }
    if ($env:ELVAR_DRY_RUN -eq '1') { $DryRun = $true }
    if ($env:ELVAR_UNINSTALL -eq '1') { $Uninstall = $true }
    $loopback = @('127.0.0.1', '::1', 'localhost', '[::1]')

    function Stop-Install([string]$Text) { throw [System.InvalidOperationException]::new($Text) }
    # This user's PATH, raw from the registry: entries such as %USERPROFILE%\bin stay unexpanded, and
    # it is written back as REG_EXPAND_SZ, so no other entry is rewritten. Setting and clearing a
    # throwaway user variable afterwards makes Windows announce the change to new terminals.
    function Get-UserPathRaw {
        $key = Get-Item -LiteralPath 'HKCU:\Environment'
        return [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    }
    function Set-UserPathRaw([string]$Value) {
        Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'Path' -Value $Value -Type ExpandString
        [Environment]::SetEnvironmentVariable('ELVAR_PATH_CHANGED', '1', 'User')
        [Environment]::SetEnvironmentVariable('ELVAR_PATH_CHANGED', $null, 'User')
    }

    try { $o = [Uri]$Origin } catch { $o = $null }
    if (-not $o -or -not $o.IsAbsoluteUri -or $o.UserInfo -or -not (
            $o.Scheme -eq 'https' -or ($o.Scheme -eq 'http' -and $loopback -contains $o.Host))) {
        Write-Host ''
        Write-Host "  Refused, nothing installed: the files must come from an https address (got $Origin)."
        Write-Host ''
        return
    }
    $Origin = $Origin.TrimEnd('/')
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    $pins = @()
    foreach ($line in ($ElvarManifest -split "`r?`n")) {
        if (-not $line.Trim()) { continue }
        $parts = $line.Trim() -split '\s+'
        if ($parts.Count -ne 2 -or $parts[0] -notmatch '^[0-9a-f]{64}$' -or
            $parts[1] -notmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*$') {
            Write-Host '  This installer''s own file list is malformed; nothing installed.'
            return
        }
        $pins += , @($parts[0], $parts[1])
    }

    $stage = Join-Path ([IO.Path]::GetTempPath()) ('elvar-install-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage | Out-Null
    $elvarHome = Join-Path $HOME '.elvar'
    $bin = Join-Path $elvarHome 'bin'
    $lib = Join-Path $elvarHome 'lib\elvar'
    $psExe = (Get-Process -Id $PID).Path
    try {
        Write-Host ''
        Write-Host '  Elvar'
        foreach ($p in $pins) {
            $dest = Join-Path $stage $p[1]
            $from = "$Origin/install-files/$($p[1])"
            try {
                Invoke-WebRequest -Uri $from -OutFile $dest -UseBasicParsing -MaximumRedirection 0 `
                    -UserAgent 'elvar-install/1 (Windows)' -TimeoutSec 30
            } catch {
                Stop-Install "Nothing installed: $from could not be fetched ($($_.Exception.Message))."
            }
            $got = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($got -ne $p[0]) {
                Stop-Install ("Nothing installed: $($p[1]) does not match the SHA-256 this installer pins.`n" +
                    "  The origin may be mid-deploy: wait a minute and run it again. If it goes on, do not run it; tell Elvar.")
            }
        }
        Write-Host ('  ' + 'Fetched'.PadRight(11) + "$($pins.Count) files from $Origin, each matched its pinned SHA-256")
        if (-not $Uninstall) {
            # 5: Elvar withdrew this version. Nothing is written yet, and what is installed here stays
            $env:ELVAR_LIB = $stage
            try { & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $stage 'elvar.ps1') allowed }
            finally { Remove-Item Env:\ELVAR_LIB -ErrorAction SilentlyContinue }
            if ($LASTEXITCODE -eq 5) { return }
        }

        $run = @{}
        if ($Org) { $run.Org = $Org }
        if ($Name) { $run.Name = $Name }
        if ($Url) { $run.Url = $Url }
        $flags = @()
        if ($Replace) { $flags += '-Replace' }
        if ($NoBrowser) { $flags += '-NoBrowser' }
        if ($NoConnect) { $flags += '-NoConnect' }
        $purge = @()
        if ($RemoveBackups) { $purge += '-RemoveBackups' }
        $named = @()
        foreach ($k in $run.Keys) { $named += @("-$k", $run[$k]) }

        if ($DryRun) {
            $env:ELVAR_LIB = $stage
            try {
                if ($Uninstall) {
                    & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $stage 'elvar.ps1') uninstall -DryRun @purge
                } else {
                    Write-Host "  Would install $bin\elvar.ps1 and $lib (dry run)"
                    & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $stage 'elvar.ps1') setup -DryRun @named @flags
                }
            } finally { Remove-Item Env:\ELVAR_LIB -ErrorAction SilentlyContinue }
            Write-Host '  Dry run: nothing on this machine was changed.'
            Write-Host ''
            $script:ElvarFinished = $true
            return
        }
        if ($Uninstall) {
            $env:ELVAR_LIB = $stage
            try { & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $stage 'elvar.ps1') uninstall @purge
                  $script:ElvarFinished = ($LASTEXITCODE -eq 0) }
            finally { Remove-Item Env:\ELVAR_LIB -ErrorAction SilentlyContinue }
            return
        }

        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        foreach ($d in @($elvarHome, $bin, (Join-Path $elvarHome 'lib'))) {
            if (-not (Test-Path -LiteralPath $d -PathType Container)) {
                New-Item -ItemType Directory -Path $d -Force | Out-Null
                & icacls.exe $d /inheritance:r /grant:r "${me}:(OI)(CI)(F)" | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Stop-Install "Nothing more was installed: $d could not be limited to this user (icacls $LASTEXITCODE)."
                }
                # run as administrator, a new folder's owner can be the Administrators group
                & icacls.exe $d /setowner $me | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Stop-Install "Nothing more was installed: this user could not be made the owner of $d (icacls $LASTEXITCODE)."
                }
            }
        }
        $new = "$lib.new.$PID"
        if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Recurse -Force }
        Copy-Item -LiteralPath $stage -Destination $new -Recurse
        if (Test-Path -LiteralPath $lib) { Remove-Item -LiteralPath $lib -Recurse -Force }
        Move-Item -LiteralPath $new -Destination $lib
        Copy-Item -LiteralPath (Join-Path $lib 'elvar.ps1') -Destination (Join-Path $bin 'elvar.ps1') -Force
        # `(goto)` ends the batch file and the rest of its line still runs: `elvar uninstall` deletes
        # this file, and cmd would otherwise look for it again and fail
        $cmd = "@echo off`r`n(goto) 2>nul & `"$psExe`" -NoProfile -ExecutionPolicy Bypass -File `"%~dp0elvar.ps1`" %*`r`n"
        [IO.File]::WriteAllText((Join-Path $bin 'elvar.cmd'), $cmd, (New-Object System.Text.ASCIIEncoding))
        Write-Host ('  ' + 'Installed'.PadRight(11) + "$bin\elvar.cmd")

        $userPath = Get-UserPathRaw
        $parts = @(if ($userPath) { $userPath -split ';' } else { @() })
        if (-not ($parts | Where-Object { $_.TrimEnd('\') -eq $bin.TrimEnd('\') })) {
            Set-UserPathRaw ((@($parts | Where-Object { $_ }) + $bin) -join ';')
            $env:Path = "$env:Path;$bin"
            Write-Host ('  ' + 'PATH'.PadRight(11) + "$bin added for this user (new terminals see it)")
        }

        & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $bin 'elvar.ps1') setup @named @flags
        # 4: Elvar did not hear this machine; 5: it withdrew this version. So nothing was wired: said above
        if ($LASTEXITCODE -in @(4, 5)) { return }
        if ($LASTEXITCODE -ne 0) {
            Write-Host ''
            Write-Host "  Installed, but 'elvar setup' did not finish (code $LASTEXITCODE): sign-in or wiring is not done."
            Write-Host '  Run it again: elvar setup'
            Write-Host ''
            return
        }
        Write-Host '  Later: elvar status, elvar wire (after adding a tool), elvar uninstall.'
        Write-Host ''
        $script:ElvarFinished = $true
    } catch [System.InvalidOperationException] {
        Write-Host ''
        Write-Host ('  ' + $_.Exception.Message)
        Write-Host ''
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Install-Elvar -DryRun:$DryRun -Uninstall:$Uninstall -Org $Org -Name $Name -Url $Url `
    -Replace:$Replace -NoBrowser:$NoBrowser -NoConnect:$NoConnect -RemoveBackups:$RemoveBackups `
    -Origin $Origin
if ($ExitCode -and -not $script:ElvarFinished) { throw 'Elvar install did not finish (see the lines above).' }
