# elvar.ps1: connect this Windows machine to Elvar and wire its agent tools.
#
#     elvar connect [-Org <slug>] [-Name <name>] [-Replace] [-NoBrowser] [-Url <door>]
#     elvar wire [-DryRun] | elvar status | elvar update [-Check] | elvar uninstall [-DryRun] [-RemoveBackups]
#     elvar updates [on|ask|off]
#
# The hosted installer (get.ps1, served as https://get.elvarsystems.co.uk/install.ps1) puts this
# file in %USERPROFILE%\.elvar\bin with an elvar.cmd beside it, and its parts in
# %USERPROFILE%\.elvar\lib\elvar, each checked against a pinned SHA-256: elvar_wire.py (finds and
# wires the agent tools, shared with macOS and Linux), elvar_agent_hook.py (asks the door about
# each of Claude Code's tool calls) and elvar_mcp_bridge.py (the door as a stdio MCP server, so no
# client config holds the token).
#
#   connect    the device code a person approves in the console (the same door
#              calls as connect.sh), the token saved where only
#              this user can read it, never printed; then `wire`. A machine that already holds a
#              token is refused unless -Replace. The web proxy its requests went through, if any,
#              is kept for the hook. Before anything is replaced or wired, one call is sent the way
#              the hook sends it: if Elvar does not hear it, it says why and exits 4, a machine
#              that was connected stays as it was, and a new one keeps its token alone.
#   setup      what the installer runs: `connect` on a machine with no token yet, then `wire`; on
#              one that has a token, the same one call, then `wire`.
#              -DryRun says what it would do; -NoConnect only wires. -Refresh is what an update runs:
#              only the tools these files are wired into already. Every later version must keep it.
#   wire       every agent tool found is wired or reported. Cursor, Codex CLI, Gemini CLI and
#              Claude Desktop get the Elvar door as an MCP server. Claude Code gets the hook in
#              its user settings, once this machine is connected.
#   update     the newest version Elvar signed, in place of this one, or nothing changed
#              (elvar_update.py). -Check only says whether there is one.
#   updates    whether that happens by itself, from a scheduled task of this user: on (the default),
#              ask (you are told, and run update) or off. With no word, says which.
#   uninstall  every Elvar entry out (configs restored from their backups when untouched
#              since), then this CLI and its PATH entry. The token file is kept.
#
# Wiring needs Python 3.9 or later (the bridge is Python). Where there is none, `wire` installs
# python.org's for this user alone, by winget; if it cannot, the token is still saved and the
# summary says what to install. No question is asked and nothing is typed to confirm.
# ASCII only: Windows PowerShell 5.1 reads a BOM-less file as ANSI.
param(
    [Parameter(Position = 0)][string]$Command = 'help',
    [Parameter(Position = 1)][string]$Value = '',
    [string]$Org = '',
    [string]$Name = '',
    [string]$Url = '',
    [switch]$Replace,
    [switch]$NoBrowser,
    [switch]$DryRun,
    [switch]$NoConnect,
    [switch]$Refresh,
    [switch]$Check,
    [string]$Python = '',
    [switch]$RemoveBackups
)
$ErrorActionPreference = 'Stop'
# build_installer.py writes this line, from the one in elvar
$Version = '1.0.0'
$DefaultUrl = 'https://api.elvarsystems.co.uk/mcp'
$ElvarHome = Join-Path $HOME '.elvar'
$Lib = if ($env:ELVAR_LIB) { $env:ELVAR_LIB } else { Join-Path $ElvarHome 'lib\elvar' }
$TokenFile = if ($env:ELVAR_DOOR_TOKEN_FILE) { $env:ELVAR_DOOR_TOKEN_FILE } else { Join-Path $ElvarHome 'agent-token' }
$Loopback = @('127.0.0.1', '::1', 'localhost', '[::1]')

function Say([string]$Text = '') { Write-Host $Text }
function Row([string]$Label, [string]$Value) { Write-Host ('  ' + $Label.PadRight(11) + $Value) }
function Fail([string]$Text, [int]$Code = 1) {
    Write-Host ''
    Write-Host ('  ' + ($Text -replace "`n", "`n  "))
    Write-Host '  Stuck? Write to help@elvarsystems.co.uk'
    Write-Host ''
    exit $Code
}
function Clean($Value, [int]$Keep = 200) {
    # what the door said, printable ASCII only: no escape or control character reaches the console
    $s = [string]$Value
    $s = $s -replace '[^\x20-\x7e]', ''
    if ($s.Length -gt $Keep) { $s = $s.Substring(0, $Keep) }
    return $s
}
function Test-Allowed([string]$Address) {
    try { $u = [Uri]$Address } catch { return $false }
    if (-not $u.IsAbsoluteUri -or $u.UserInfo) { return $false }
    if ($u.Scheme -eq 'https') { return $true }
    return ($u.Scheme -eq 'http' -and $Loopback -contains $u.Host)
}

# Only this user may read or change it: inheritance cut, one full-control entry for this user,
# and this user its owner. The Windows form of a 0600 file or a 0700 folder. The owner is set
# because a PowerShell run as administrator makes a new file's owner the Administrators group on
# many setups, and the bridge refuses a token file this user does not own. -Refusal is the
# message a failure stops with, in place of the path's own.
function Protect-Path([string]$Path, [switch]$Folder, [string]$Refusal = '') {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $grant = if ($Folder) { "${me}:(OI)(CI)(F)" } else { "${me}:(F)" }
    & icacls.exe $Path /inheritance:r /grant:r $grant | Out-Null
    if ($LASTEXITCODE -ne 0) {
        if ($Refusal) { Fail "$Refusal (icacls $LASTEXITCODE)." }
        Fail "Could not limit $Path to this user (icacls $LASTEXITCODE)."
    }
    & icacls.exe $Path /setowner $me | Out-Null
    if ($LASTEXITCODE -ne 0) {
        if ($Refusal) { Fail "$Refusal (icacls $LASTEXITCODE)." }
        Fail "Could not make this user the owner of $Path (icacls $LASTEXITCODE)."
    }
}
# A file of Elvar's that this user does not own is refused by the bridge; say so, and how to fix
# it. The bridge's rule (elvar_mcp_bridge.py, _windows_not_mine): taking the ownership back is
# the fix only when the owner is the Administrators group, which is what an install run as
# administrator leaves. Any other owner means the file did not come from Elvar's installer, and
# taking it over would trust a token or a door this person never chose.
function Show-ForeignOwner([string]$Path, [string]$What) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $mine = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $owner = $null
    try { $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]) } catch { }
    if ($owner -and $owner -eq $mine) { return }
    Say ''
    if (-not $owner) {
        Say "  The $What at $Path is refused by the agent tools: its owner could not be read."
    } else {
        $name = $null
        try { $name = $owner.Translate([System.Security.Principal.NTAccount]).Value } catch { }
        $who = if ($name) { "$name ($($owner.Value))" } else { $owner.Value }
        Say "  The $What at $Path is owned by $who, not by this user, so the agent tools refuse it."
        if ($owner.Value -eq 'S-1-5-32-544') {
            $quoted = $Path -replace "'", "''"
            Say '  An install run as administrator leaves it so. To fix it, run this in PowerShell as'
            Say '  this user, not as administrator:'
            Say ("    icacls '" + $quoted + "' /setowner '*" + $mine.Value + "'")
            return
        }
    }
    Say "  Elvar's installer does not leave a file so: check where it came from. If you did not"
    Say '  put it there, delete it and run: elvar connect -Replace'
}
function Show-ForeignOwners {
    Show-ForeignOwner $TokenFile 'token'
    Show-ForeignOwner (Join-Path $ElvarHome 'hook.conf') 'server config'
}
function New-PrivateFolder([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
        Protect-Path $Path -Folder
    }
}
function Write-PrivateFile([string]$Path, [string]$Text) {
    $tmp = "$Path.tmp.$PID"
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    New-Item -ItemType File -Path $tmp | Out-Null
    Protect-Path $tmp
    [System.IO.File]::WriteAllText($tmp, $Text, (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

# The web proxy Invoke-Door's requests to this door went through, as http://host:port, or ''.
# Asked of what Invoke-WebRequest itself asks, so a proxy script (PAC) is already worked out.
# A sign-in is there only when HTTPS_PROXY held one (PowerShell 7): it is kept, and never said.
function Get-DoorProxy([string]$Door) {
    try {
        $to = [Uri]$Door
        if ($to.Scheme -ne 'https' -or $Loopback -contains $to.Host) { return '' }
        $web = if ($PSVersionTable.PSVersion.Major -ge 7) { [System.Net.Http.HttpClient]::DefaultProxy } else { [System.Net.WebRequest]::DefaultWebProxy }
        if ($null -eq $web -or $web.IsBypassed($to)) { return '' }
        $via = $web.GetProxy($to)
        if ($null -eq $via -or $via.Authority -eq $to.Authority) { return '' }
        if (@('http', 'https') -notcontains $via.Scheme) { return '' }
        $login = ''
        $known = if ($web.Credentials) { $web.Credentials.GetCredential($via, 'Basic') } else { $null }
        if ($known -and $known.UserName -and $known.Password) {
            $login = [Uri]::EscapeDataString($known.UserName) + ':' + [Uri]::EscapeDataString($known.Password) + '@'
        }
        return "http://$login$($via.Host):$($via.Port)"
    } catch { return '' }
}
# The door this computer already uses, or '' when hook.conf is one the hook refuses (another owner,
# or its folder's permissions): Show-ForeignOwners says so, and writing it again as this user's
# would make it trusted.
function Get-KnownDoor {
    $path = Join-Path $ElvarHome 'hook.conf'
    if (-not (Test-Path -LiteralPath $path)) { return $DefaultUrl }
    try {
        $acl = Get-Acl -LiteralPath $path
        $mine = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]) -ne $mine -or -not $acl.AreAccessRulesProtected) { return '' }
        $named = Field ([System.IO.File]::ReadAllText($path) | ConvertFrom-Json) 'door_url'
    } catch { return '' }
    if ($named) { return [string]$named }
    return $DefaultUrl
}
# The proxy in a hook.conf that Get-KnownDoor takes, or ''.
function Get-KnownProxy {
    $path = Join-Path $ElvarHome 'hook.conf'
    if (-not (Test-Path -LiteralPath $path) -or -not (Get-KnownDoor)) { return '' }
    return [string](Field ([System.IO.File]::ReadAllText($path) | ConvertFrom-Json) 'proxy')
}
# An update is run from any window: the token stays the one that the tools' own entries name. When they name different
# ones, it has been said and nothing is changed. JSON, since a path need not be in the console's code page.
function Use-KnownToken {
    $py = Find-Python
    if (-not $py) { return }
    $said = & $py -I (Join-Path $Lib 'elvar_wire.py') token --json --platform windows --home $HOME
    if ($LASTEXITCODE -eq 3) { return } # no entry says
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $path = [string]("$said" | ConvertFrom-Json).token_file
    $env:ELVAR_DOOR_TOKEN_FILE = $path # an empty one is none
    $script:TokenFile = if ($path) { $path } else { Join-Path $ElvarHome 'agent-token' }
}
# The token in $From and a hook.conf for $Door, put in place once Elvar has heard one call made with
# them, by the hook itself, from a folder of their own: the hook reads hook.conf from the .elvar it
# runs in. hook.conf holds what the hook will not take from its environment, since a repository's
# settings can set that: the door, when it is not Elvar's own, and the proxy. If Elvar does not
# hear it, a computer that had a token keeps everything as it was, and a new one keeps this token.
function Confirm-Connection([string]$Door, [string]$From) {
    $trusted = [bool]$Door  # Get-KnownDoor's '': the hook ignores that hook.conf, and it stays there
    if (-not $trusted) { $Door = $DefaultUrl }
    $conf = @{}
    # what else hook.conf says (the app keeps things there too) stays, unless this is another door
    $old = Join-Path $ElvarHome 'hook.conf'
    $known = Get-KnownDoor
    if ($known -and $Door -in @($DefaultUrl, $known) -and (Test-Path -LiteralPath $old)) {
        foreach ($p in ([System.IO.File]::ReadAllText($old) | ConvertFrom-Json).PSObject.Properties) {
            if ($p.Name -notin @('door_url', 'proxy')) { $conf[$p.Name] = $p.Value }
        }
    }
    if ($Door -ne $DefaultUrl) { $conf.door_url = $Door }
    # an update is run from any window: the proxy stays the one the hook has already, or none
    $proxy = if (-not $trusted) { '' } elseif ($Refresh) { Get-KnownProxy } else { Get-DoorProxy $Door }
    if ($proxy) { $conf.proxy = $proxy }
    $new = $From -ne $TokenFile
    $first = $new -and -not (Test-Path -LiteralPath $TokenFile)
    $heard = $false
    $stage = Join-Path $ElvarHome "new.$PID"
    $made = Join-Path $stage '.elvar\hook.conf'
    try {
        New-Item -ItemType Directory -Path (Join-Path $stage '.elvar\bin') -Force | Out-Null
        foreach ($part in @('elvar_agent_hook.py', 'elvar_mcp_bridge.py')) {
            Copy-Item -LiteralPath (Join-Path $Lib $part) -Destination (Join-Path $stage ".elvar\bin\$part") -Force
        }
        Write-PrivateFile $made (($conf | ConvertTo-Json -Compress -Depth 5) + "`n")
        $py = Find-Python
        if (-not $py) { Install-Python; $py = Find-Python }
        if ($py) {
            $was = $env:ELVAR_DOOR_TOKEN_FILE
            $env:ELVAR_DOOR_TOKEN_FILE = $From
            try {
                if ($proxy) {  # kept only where Elvar is not reached without it
                    $needless = & $py -I (Join-Path $stage '.elvar\bin\elvar_agent_hook.py') needless
                    if ($LASTEXITCODE -eq 0) {
                        Say "  $needless"
                        $proxy = ''
                        $conf.Remove('proxy')
                        Write-PrivateFile $made (($conf | ConvertTo-Json -Compress) + "`n")
                    }
                }
                & $py -I (Join-Path $stage '.elvar\bin\elvar_agent_hook.py') check
                $heard = $LASTEXITCODE -eq 0
            } finally { $env:ELVAR_DOOR_TOKEN_FILE = $was }
        } else {
            Say '  No Python 3.9 or later was found, and the hook runs on it: no call could be made.'
            Say '  Install it: winget install Python.Python.3.13'
        }
        if ($heard -or $first) {
            if ($new) {
                # an old business is never left beside a new token
                if (Test-Path -LiteralPath "$TokenFile.business") { Remove-Item -LiteralPath "$TokenFile.business" -Force }
                Move-Item -LiteralPath $From -Destination $TokenFile -Force
                if (Test-Path -LiteralPath "$From.business") { Move-Item -LiteralPath "$From.business" -Destination "$TokenFile.business" -Force }
            }
            $kept = Join-Path $ElvarHome 'hook.conf'
            if ($trusted -and ($conf.Count -gt 0 -or (Test-Path -LiteralPath $kept))) {
                Move-Item -LiteralPath $made -Destination $kept -Force
                if ($proxy) { Row 'Proxy' ("{0}, kept for the hook in {1} (this user only)" -f ($proxy -replace '^http://([^@]*@)?', ''), $kept) }
            }
        }
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        if ($new) {
            # stopped half way on a new computer (Ctrl-C, an error): a token can be collected only once
            if ($first -and (Test-Path -LiteralPath $From) -and -not (Test-Path -LiteralPath $TokenFile)) {
                if (Test-Path -LiteralPath "$From.business") { Move-Item -LiteralPath "$From.business" -Destination "$TokenFile.business" -Force }
                Move-Item -LiteralPath $From -Destination $TokenFile -Force
            }
            Remove-Item -LiteralPath $From, "$From.business" -Force -ErrorAction SilentlyContinue
        }
    }
    if ($heard) { return }
    $left = if ($first) { "The sign-in is kept, so this can be finished without another approval." }
        else { "What was here is as it was: the settings, the token and hook.conf." }
    if ($new -and -not $first) { $left += "`nThe new connection was dropped: retire it on the console's Machines page." }
    $again = if ($new -and -not $first) { "elvar connect -Url $Door -Replace" } else { 'elvar setup' }
    if (-not $py) {  # nothing was sent, so nothing is said about Elvar not hearing
        Fail ("NOT WORKING YET. Python 3.9 or later is missing, so no call was made and no agent tool was given the hook.`n$left`n" +
            "Install it (winget install Python.Python.3.13), then run: $again") 4
    }
    Fail ("NOT WORKING YET. Elvar did not hear this computer, so no agent tool was given the hook.`n$left`n" +
        "If this network goes out through a web proxy, set it in Windows' proxy settings.`n" +
        "Then run: $again`n" +
        "If it said above that this computer is disconnected, run instead: elvar connect -Url $Door -Replace") 4
}

function Find-Python {
    # (path) of a Python 3.9+ with ssl, or $null. The Microsoft Store's stub fails the probe.
    if ($Python) { return $Python } # an update a timer started: its own, not whatever is on this PATH
    $probe = 'import sys, ssl; sys.exit(0 if sys.version_info >= (3, 9) else 1)'
    # the last ones by their place: one installed a moment ago is not on this window's PATH
    $mine = @(Get-ChildItem -Path (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python3*\python.exe') -ErrorAction SilentlyContinue |
        ForEach-Object { , @($_.FullName) })
    foreach ($c in @(@('py', '-3'), @('python3'), @('python')) + $mine) {
        if (-not (Get-Command $c[0] -ErrorAction SilentlyContinue)) { continue }
        $rest = @($c | Select-Object -Skip 1)
        try {
            & $c[0] @rest -I -c $probe 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { continue }
            $exe = (& $c[0] @rest -I -c 'import sys; print(sys.executable)' 2>$null | Select-Object -First 1)
            if ($exe) { return ([string]$exe).Trim() }
        } catch { continue }
    }
    return $null
}

function Install-Python {
    # python.org's own package, for this user: no administrator password. Quiet when it cannot: the caller looks again.
    if (-not (Get-Command 'winget' -ErrorAction SilentlyContinue)) { return }
    Say '  Installing Python for this user (the agent tools'' hook runs on it). This takes a minute.'
    try {
        & winget install --id Python.Python.3.13 --exact --source winget --scope user --silent `
            --accept-package-agreements --accept-source-agreements --disable-interactivity 2>$null | Out-Null
    } catch { }
    Confirm-Version # it could not be asked before
}

# Whether Elvar withdrew this version. The installer asks before it writes anything; where there is no Python yet, it is
# asked as soon as there is one, before any agent tool is given the hook. Only a proven answer (5) stops it.
function Confirm-Version {
    $py = Find-Python
    if (-not $py) { return }
    & $py -I -B (Join-Path $Lib 'elvar_update.py') install
    if ($LASTEXITCODE -eq 5) { exit 5 }
}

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

function Invoke-Wire([string]$Mode, [switch]$Dry, [switch]$Purge) {
    $py = Find-Python
    if (-not $py -and $Mode -eq 'wire' -and -not $Dry) { Install-Python; $py = Find-Python }
    if (-not $py) {
        Say ''
        Say '  No Python 3.9 or later was found, so no agent tool is wired yet.'
        Say '  Install it (winget install Python.Python.3.13), then run: elvar wire'
        Say ''
        return
    }
    # -I: the current folder is never on the path, so no planted module there is imported. The
    # MCP entry's interpreter is elvar_wire.py's choice: this Python's base install, never a venv.
    $wireArgs = @('-I', (Join-Path $Lib 'elvar_wire.py'), $Mode, '--platform', 'windows',
        '--bridge', (Join-Path $ElvarHome 'lib\elvar\elvar_mcp_bridge.py'), '--home', $HOME)
    if ($Dry) { $wireArgs += '--dry-run' }
    if ($Purge) { $wireArgs += '--remove-backups' }
    if ($Refresh -and $Mode -eq 'wire') { $wireArgs += '--refresh' }
    & $py @wireArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } # as elvar's set -e: an update then puts the old version back
}
# elvar_update.py's exit code. It starts the new elvar.ps1 with the PowerShell this one runs in.
function Invoke-Update([string]$Mode) {
    $py = Find-Python
    if (-not $py -and $Mode -eq 'status') { return } # Invoke-Wire has said it
    if (-not $py) { Fail 'Elvar needs Python 3.9 or later. Install it: winget install Python.Python.3.13' }
    $updateArgs = @('-I', (Join-Path $Lib 'elvar_update.py'), $Mode, '--shell', (Get-Process -Id $PID).Path)
    if ($Check) { $updateArgs += '--check' }
    if ($Value) { $updateArgs += $Value }
    & $py @updateArgs
    exit $LASTEXITCODE
}

function Invoke-Door([string]$Base, [string]$Path, [hashtable]$Body) {
    # @{ Status; Body } ; $null when the door did not answer
    $json = $Body | ConvertTo-Json -Compress
    $agent = "elvar-connect/1 (Windows; powershell $($PSVersionTable.PSVersion))"
    $status = 0; $content = ''
    try {
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            $r = Invoke-WebRequest -Uri ($Base + $Path) -Method Post -Body $json `
                -ContentType 'application/json' -UserAgent $agent -TimeoutSec 20 `
                -MaximumRedirection 0 -SkipHttpErrorCheck -UseBasicParsing
            $status = [int]$r.StatusCode; $content = [string]$r.Content
        } else {
            try {
                $r = Invoke-WebRequest -Uri ($Base + $Path) -Method Post -Body $json `
                    -ContentType 'application/json' -UserAgent $agent -TimeoutSec 20 `
                    -MaximumRedirection 0 -UseBasicParsing
                $status = [int]$r.StatusCode; $content = [string]$r.Content
            } catch [System.Net.WebException] {
                $resp = $_.Exception.Response
                if (-not $resp) { throw }
                $status = [int]$resp.StatusCode
                # 5.1 has already read this stream to its end (into ErrorDetails): unrewound it
                # reads empty, and a pending approval looks like a refusal
                $stream = $resp.GetResponseStream()
                if ($stream.CanSeek) { $stream.Position = 0 }
                $content = (New-Object System.IO.StreamReader($stream)).ReadToEnd()
                if (-not $content -and $_.ErrorDetails) { $content = [string]$_.ErrorDetails.Message }
            }
        }
    } catch {
        return $null
    }
    $parsed = $null
    try { $parsed = $content | ConvertFrom-Json } catch { $parsed = $null }
    if ($null -eq $parsed -or $parsed -isnot [psobject]) { $parsed = New-Object psobject }
    return @{ Status = $status; Body = $parsed }
}
function Field($Obj, [string]$Key) {
    if ($null -eq $Obj) { return $null }
    $p = $Obj.PSObject.Properties[$Key]
    if ($p) { return $p.Value } else { return $null }
}

function Invoke-Connect {
    $door = if ($Url) { $Url } else { $DefaultUrl }
    if (-not (Test-Allowed $door)) { Fail "Refused, nothing asked: the server address must be https (got $door)." 64 }
    $base = $door.TrimEnd('/')
    if ((Test-Path -LiteralPath $TokenFile) -and -not $Replace) {
        Fail ("This machine already has a token at $TokenFile.`n" +
            "Connecting it again makes a second machine. Retire the old one on the console's`n" +
            "Machines page, then run this again with -Replace.")
    }
    # the token can be collected only once: where it goes is proved writable first
    $folder = Split-Path -Parent $TokenFile
    New-PrivateFolder $ElvarHome
    New-PrivateFolder $folder
    $probe = "$TokenFile.probe.$PID"
    try { New-Item -ItemType File -Path $probe -Force | Out-Null }
    catch { Fail "Refused, nothing asked: the token cannot be written to $TokenFile." }
    # and limited to this user, its owner too, as the token's file will be
    $refusal = "Refused, nothing asked: the token file $TokenFile could not be limited to this user, with this user as its owner"
    try { Protect-Path $probe -Refusal $refusal } finally { Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue }

    $machine = if ($Name) { $Name } else { $env:COMPUTERNAME }
    $machine = (($machine.ToLower() -replace '[^a-z0-9._-]+', '-') -replace '^[._-]+', '')
    if ($machine.Length -gt 63) { $machine = $machine.Substring(0, 63) }
    if (-not $machine) { Fail "This machine's name gives no usable name. Run this again with -Name <name>." 64 }

    Say ''
    Say '  Connect this machine to Elvar'
    Say ''
    Row 'Machine' $machine
    Row 'Server' (Clean $base)
    Say ''
    $ask = @{ name = $machine }
    if ($Org) { $ask.org = $Org }
    $start = Invoke-Door $base '/connect/start' $ask
    if ($null -eq $start) { Fail "The server did not answer.`nCheck the address and the network, then run this again." }
    if ($start.Status -eq 429) { Fail 'The server is busy: too many requests from this address. Wait a minute and run this again.' }
    $code = Field $start.Body 'user_code'; $device = Field $start.Body 'device_code'
    if ($start.Status -ne 200 -or -not ($code -is [string]) -or -not ($device -is [string])) {
        Fail ("The server would not start a connection (HTTP {0}: {1})." -f $start.Status, (Clean (Field $start.Body 'error')))
    }
    $page = Field $start.Body 'verification_uri_complete'
    if (-not $page) { $page = Field $start.Body 'verification_uri' }
    $page = Clean $page 500
    $expires = 600; $interval = 5
    try { $expires = [Math]::Min(1800, [Math]::Max(1, [int](Field $start.Body 'expires_in'))) } catch { $expires = 600 }
    try { $interval = [Math]::Min(60, [Math]::Max(1, [int](Field $start.Body 'interval'))) } catch { $interval = 5 }
    Row 'Open' $page
    Row 'Code' (Clean $code 32)
    Say ''
    Say ("  Sign in, check the page shows this code, and approve it. It expires in {0} minutes." -f [Math]::Max(1, [Math]::Round($expires / 60)))
    Say ''
    if (-not $NoBrowser -and $env:ELVAR_NO_BROWSER -ne '1' -and [Environment]::UserInteractive -and
        $page -and (Test-Allowed $page)) {
        try { Start-Process $page | Out-Null; Say '  The page is open in your browser.' } catch { }
    }
    Row 'Waiting' 'for approval'
    $deadline = (Get-Date).AddSeconds($expires)
    $said = $false
    $answer = $null
    while ($true) {
        Start-Sleep -Seconds $interval
        if ((Get-Date) -ge $deadline) { Fail "The code expired before it was approved. Nothing was saved.`nRun this again for a new code." }
        $poll = Invoke-Door $base '/connect/poll' @{ device_code = $device }
        if ($null -eq $poll -or ($poll.Status -ge 500 -and (Field $poll.Body 'status') -ne 'expired')) {
            if (-not $said) { $said = $true; Row '' 'the server did not answer; still trying' }
            continue
        }
        $err = Field $poll.Body 'error'
        if ($poll.Status -eq 200 -and (Field $poll.Body 'access_token')) { $answer = $poll.Body; break }
        if ($err -eq 'authorization_pending') { continue }
        if ($err -eq 'slow_down' -or $poll.Status -eq 429) { $interval = [Math]::Min(60, $interval + 5); continue }
        if ($err -eq 'access_denied') { Fail 'Refused in the console. Nothing was saved on this machine.' }
        if ($err -eq 'expired_token') { Fail "The code is no longer valid. Nothing was saved.`nRun this again for a new code." }
        Fail ("The server answered HTTP {0} ({1}). Nothing was saved." -f $poll.Status, (Clean $err))
    }
    $token = [string](Field $answer 'access_token')
    if ($token -notmatch '^elvar_mcp_[A-Za-z0-9_-]{12,200}$') {
        Fail "The approval came back without a token this machine can use. Nothing was saved.`nRetire the machine on the console's Machines page and run this again."
    }
    # beside the token file, not over it: Confirm-Connection moves it there. The business goes with it
    $business = [string](Field $answer 'org_id')
    if (Test-Path -LiteralPath "$TokenFile.new.business") { Remove-Item -LiteralPath "$TokenFile.new.business" -Force }
    Write-PrivateFile "$TokenFile.new" ($token + "`n")
    Remove-Variable token
    if ($business -cmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') {
        Write-PrivateFile "$TokenFile.new.business" ($business + "`n")
    }
    Row 'Waiting' 'approved'
    Say ''
    $slug = Clean (Field $answer 'org_slug') 64
    Row 'Connected' $(if ($slug) { $slug } else { 'approved' })
    $nhi = Field $answer 'nhi'
    if ($nhi) { Row 'Identity' (Clean $nhi 128) }
    Row 'Token' ($(if (Test-Path -LiteralPath $TokenFile) { 'to replace ' } else { '' }) + "$TokenFile (this user only)")
    Say ''
    Confirm-Connection $door "$TokenFile.new"
}

function Invoke-Uninstall {
    if ($DryRun) {
        Invoke-Wire 'unwire' -Dry -Purge:$RemoveBackups
        Say "  Would also remove: $ElvarHome\bin\elvar.ps1, elvar.cmd, $ElvarHome\lib\elvar, the update task and the PATH entry."
        Say '  The token file would be kept.'
        Say ''
        return
    }
    Invoke-Wire 'unwire' -Purge:$RemoveBackups
    $bin = Join-Path $ElvarHome 'bin'
    $userPath = Get-UserPathRaw
    if ($userPath) {
        $kept = @($userPath -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $bin.TrimEnd('\')) })
        $joined = $kept -join ';'
        if ($joined -ne $userPath) { Set-UserPathRaw $joined }
    }
    foreach ($f in @((Join-Path $bin 'elvar.ps1'), (Join-Path $bin 'elvar.cmd'), (Join-Path $ElvarHome 'wired.json'), (Join-Path $ElvarHome 'update.json'), (Join-Path $ElvarHome 'update.lock'))) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
    foreach ($installed in @('lib\elvar', 'lib\elvar.next', 'lib\elvar.old') | ForEach-Object { Join-Path $ElvarHome $_ }) {
        if (Test-Path -LiteralPath $installed) { Remove-Item -LiteralPath $installed -Recurse -Force }
    }
    # nothing here goes out through the proxy any more, and its sign-in is a password
    $kept = Join-Path $ElvarHome 'hook.conf'
    if ((Test-Path -LiteralPath $kept) -and (Get-KnownDoor)) {  # '' is a file the hook refuses: left as it is
        $conf = [System.IO.File]::ReadAllText($kept) | ConvertFrom-Json
        if (Field $conf 'proxy') {
            Write-PrivateFile $kept (($conf | Select-Object -Property * -ExcludeProperty proxy | ConvertTo-Json -Compress) + "`n")
            Say "  The proxy is gone from $kept."
        }
    }
    Say ''
    Say "  Elvar is off this machine's agent tools. Kept: the token at $TokenFile."
    Say "  Retire this machine on the console's Machines page, then delete that file."
    Say ''
}

switch ($Command) {
    'connect' { Invoke-Connect; Invoke-Wire 'wire' }
    'setup' {
        if ($Refresh) { Use-KnownToken }
        $has = (Test-Path -LiteralPath $TokenFile) -and -not $Replace
        if ($DryRun) {
            Say ''
            if ($has) { Row 'Connect' "already connected: the token at $TokenFile is kept (dry run)" }
            elseif ($NoConnect) { Row 'Connect' 'not now (-NoConnect); later: elvar connect (dry run)' }
            else { Row 'Connect' 'would ask the server for a code for a person to approve (dry run)' }
            Invoke-Wire 'wire' -Dry
        } elseif ($has) {
            Say ''
            Say '  This machine is already connected; its token is kept.'
            Show-ForeignOwners
            Confirm-Connection (Get-KnownDoor) $TokenFile
            Invoke-Wire 'wire'
        } elseif ($NoConnect -or $Refresh) {
            Say ''
            Say '  Not connected yet. When you are ready: elvar connect'
            Invoke-Wire 'wire'
        } else {
            Invoke-Connect; Invoke-Wire 'wire'
        }
    }
    'wire' { if ($DryRun) { Invoke-Wire 'wire' -Dry } else { Invoke-Wire 'wire' } }
    'status' { Invoke-Wire 'status'; Show-ForeignOwners; Invoke-Update 'status' }
    'update' { Invoke-Update 'update' }
    'updates' { Invoke-Update 'updates' }
    'allowed' { Confirm-Version } # get.ps1's question
    'uninstall' { Invoke-Uninstall }
    'version' { Say "elvar $Version ($Lib)" }
    default {
        Say 'elvar connect [-Org <slug>] [-Name <name>] [-Replace] [-NoBrowser] [-Url <address>]'
        Say 'elvar updates [on|ask|off]'
        Say 'elvar wire [-DryRun] | elvar status | elvar update [-Check] | elvar uninstall [-DryRun] [-RemoveBackups] | elvar version'
        if ($Command -ne 'help') { exit 64 }
    }
}
