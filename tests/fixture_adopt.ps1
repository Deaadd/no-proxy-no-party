# Exercise only Request-Close with synthetic processes and CIM responses.
# No platform script is executed and no real process is queried or closed.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Platform PowerShell syntax invalid' }
$functions = @($ast.FindAll({param($n)
  $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Request-Close'
}, $true))
if ($functions.Count -ne 1) { throw 'Request-Close changed or missing; adapt fixture before running' }
$function = $functions[0]

# Refuse new commands or method calls until their mocks have been reviewed.
foreach ($command in $function.Body.FindAll({param($n)
  $n -is [System.Management.Automation.Language.CommandAst]
}, $true)) {
  $name = $command.GetCommandName()
  if (!$name -or $name -notin @('Get-Process', 'Get-CimInstance', 'Invoke-CimMethod', 'Where-Object') -or
      $command.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown) {
    throw "Unmocked command in Request-Close: $name"
  }
}
foreach ($call in $function.Body.FindAll({param($n)
  $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst]
}, $true)) {
  $member = $call.Member
  if ($member -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or
      $member.Value -notin @('CloseMainWindow', 'Equals', 'ToUniversalTime', 'Kill') -or
      ($call.Static -and ($member.Value -ne 'Equals' -or
       $call.Expression -isnot [System.Management.Automation.Language.TypeExpressionAst] -or
       $call.Expression.TypeName.FullName -notin @('string', 'System.String')))) {
    throw 'Unmocked method in Request-Close'
  }
}
if (@($function.Body.FindAll({param($n)
  $n -is [System.Management.Automation.Language.RedirectionAst] -or
  $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -or
  ($n -is [System.Management.Automation.Language.VariableExpressionAst] -and
   $n.VariablePath.IsDriveQualified)
}, $true)).Count) { throw 'Unexpected side effect in Request-Close' }

$script:processes = @()
$script:closed = [System.Collections.Generic.List[int]]::new()
$script:cimIds = [System.Collections.Generic.List[int]]::new()
$script:violations = [System.Collections.Generic.List[string]]::new()
$sid = 'S-1-5-21-111-222-333-1001'
$session = 7
$d = @{
  chat = 'C:\FixtureOnly\ChatGPT\ChatGPT.exe'
  anti = 'C:\FixtureOnly\Antigravity\Antigravity.exe'
  chrome = 'C:\FixtureOnly\Chrome\chrome.exe'
}

function New-FixtureProcess {
  param([int]$Id, [string]$Name, [string]$Path, [int]$SessionId = 7,
        [long]$Window = 1, [bool]$Exited = $false, [string]$Owner = $sid,
        [int]$OwnerResult = 0, [bool]$CimMissing = $false, [datetime]$Started = '2025-01-01')
  $process = [pscustomobject]@{
    StartTime = $Started; Handle = 42; Id = $Id; ProcessName = $Name; Path = $Path; SessionId = $SessionId
    MainWindowHandle = [IntPtr]::new($Window); HasExited = $Exited
    FixtureOwner = $Owner; FixtureOwnerResult = $OwnerResult; FixtureCimMissing = $CimMissing
  }
  $process | Add-Member -MemberType ScriptMethod -Name CloseMainWindow -Value {
    $script:closed.Add([int]$this.Id)
    return $true
  }
  $process | Add-Member -MemberType ScriptMethod -Name Kill -Value {
    $script:closed.Add(10000+[int]$this.Id)
  }
  return $process
}

# These names shadow every process/CIM command accepted by the AST check.
function Get-Process {
  [CmdletBinding()]param([string[]]$Name, [int[]]$Id)
  $items = $script:processes
  if ($Name) { $items = @($items | Where-Object { $_.ProcessName -in $Name }) }
  if ($Id) { $items = @($items | Where-Object { $_.Id -in $Id }) }
  $items
}
function Get-CimInstance {
  [CmdletBinding()]param([string]$ClassName, [string]$Filter, [string[]]$Property)
  if ($ClassName -ne 'Win32_Process' -or $Property.Count -ne 1 -or $Property[0] -ne 'ProcessId' -or
      $Filter -notmatch '^\s*ProcessId\s*=\s*(\d+)\s*$') {
    $script:violations.Add('Unexpected CIM query')
    throw 'Unexpected synthetic CIM query'
  }
  $processId = [int]$Matches[1]
  $script:cimIds.Add($processId)
  $process = @($script:processes | Where-Object Id -eq $processId)
  if ($process.Count -ne 1) {
    $script:violations.Add('Unknown process ID')
    throw 'Unknown synthetic process ID'
  }
  if ($process[0].FixtureCimMissing) { return }
  return $process[0]
}
function Invoke-CimMethod {
  [CmdletBinding()]param($InputObject, [string]$MethodName)
  if (!$InputObject) { throw 'No matching synthetic CIM instance' }
  if ($MethodName -ne 'GetOwnerSid' -or
      $InputObject.Id -notin @($script:processes.Id)) {
    $script:violations.Add('Unexpected CIM method')
    throw 'Unexpected synthetic CIM method'
  }
  [pscustomobject]@{ Sid = $InputObject.FixtureOwner; ReturnValue = $InputObject.FixtureOwnerResult }
}

# Define only the extracted function after all mocks are installed.
. ([scriptblock]::Create($function.Extent.Text))
$passed = 0; $failed = 0
function Test-FixtureCase {
  param([string]$Name, [object[]]$Processes, [int[]]$Expected = @(), $Targets = $d,
        [string]$OwnerSid = $sid, [string]$ForceApps = '')
  try {
    $script:processes = @($Processes)
    $script:closed.Clear(); $script:cimIds.Clear(); $script:violations.Clear()
    $null = Request-Close $Targets $session $OwnerSid $ForceApps ([datetime]"2025-02-01")
    if ($script:violations.Count) { throw ($script:violations -join ', ') }
    if (($script:closed -join ',') -ne ($Expected -join ',')) {
      throw "closed [$($script:closed -join ',')], expected [$($Expected -join ',')]"
    }
    $script:passed++; "PASS $Name"
  } catch {
    $script:failed++; "FAIL $Name : $($_.Exception.Message)"
  }
}

Test-FixtureCase 'exact ChatGPT and Antigravity windows' @(
  (New-FixtureProcess 101 'ChatGPT' $d.chat),
  (New-FixtureProcess 102 'Antigravity' $d.anti),
  (New-FixtureProcess 103 'chrome' $d.chrome)
) @(101,102)
Test-FixtureCase 'lookalikes and incorrect paths' @(
  (New-FixtureProcess 201 'ChatGPTHelper' $d.chat),
  (New-FixtureProcess 202 'ChatGPT' 'C:\FixtureOnly\Other\ChatGPT.exe'),
  (New-FixtureProcess 203 'Antigravity' 'C:\FixtureOnly\Antigravity\..\Other\Antigravity.exe'),
  (New-FixtureProcess 204 'Antigravity' ''),
  (New-FixtureProcess 205 'chrome' $d.chrome),
  (New-FixtureProcess 206 'ChatGPT' $d.anti),
  (New-FixtureProcess 207 'Antigravity' $d.chat)
)
Test-FixtureCase 'background and exited windows' @(
  (New-FixtureProcess 301 'ChatGPT' $d.chat -Window 0),
  (New-FixtureProcess 302 'Antigravity' $d.anti -Exited $true)
)
Test-FixtureCase 'foreign session, owner and unavailable identity' @(
  (New-FixtureProcess 401 'ChatGPT' $d.chat -SessionId 8),
  (New-FixtureProcess 402 'ChatGPT' $d.chat -Owner 'S-1-5-21-111-222-333-1002'),
  (New-FixtureProcess 403 'Antigravity' $d.anti -Owner ''),
  (New-FixtureProcess 404 'Antigravity' $d.anti -OwnerResult 2),
  (New-FixtureProcess 405 'ChatGPT' $d.chat -CimMissing $true)
)
Test-FixtureCase 'only the matching application is closed' @(
  (New-FixtureProcess 501 'ChatGPT' $d.chat),
  (New-FixtureProcess 502 'Antigravity' 'C:\FixtureOnly\Other\Antigravity.exe'),
  (New-FixtureProcess 503 'chrome' $d.chrome)
) @(501)
Test-FixtureCase 'absent target paths never close applications' @(
  (New-FixtureProcess 601 'ChatGPT' $d.chat),
  (New-FixtureProcess 602 'Antigravity' $d.anti),
  (New-FixtureProcess 603 'chrome' $d.chrome)
) @() @{chat=$null; anti=$null; chrome=$d.chrome}
Test-FixtureCase 'empty caller and process SIDs do not match' @(
  (New-FixtureProcess 701 'ChatGPT' $d.chat -Owner ''),
  (New-FixtureProcess 702 'Antigravity' $d.anti -Owner '')
) @() $d ''

$sample = @(
  (New-FixtureProcess 801 'ChatGPT' $d.chat -Window 0),
  (New-FixtureProcess 802 'Antigravity' $d.anti),
  (New-FixtureProcess 803 'ChatGPT' $d.chat -SessionId 9),
  (New-FixtureProcess 804 'ChatGPT' $d.chat -Owner 'S-1-9'),
  (New-FixtureProcess 805 'ChatGPT' $d.chat -Started '2025-03-01'),
  (New-FixtureProcess 806 'ChatGPT' $d.chat -CimMissing $true),
  (New-FixtureProcess 807 'ChatGPT' $d.anti),
  (New-FixtureProcess 808 'chrome' $d.chrome),
  (New-FixtureProcess 809 'ChatGPT' $d.chat -Exited $true)
)
Test-FixtureCase 'force chat only' $sample @(10801) -ForceApps chat
Test-FixtureCase 'force anti only' $sample @(10802) -ForceApps anti
Test-FixtureCase 'force both trusted targets' $sample @(10801,10802) -ForceApps both
Test-FixtureCase 'refuse invalid scope' $sample @() -ForceApps unknown

"$passed/$($passed+$failed) PASS, $failed failed. Synthetic process and CIM mocks only."
exit [int]($failed -gt 0)
