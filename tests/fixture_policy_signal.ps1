# Actual pure policy-signal assembly and branch dispatch, all providers mocked.
# Never evaluates production registry, COM/service, firewall, task, process or FS discovery.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$t,[ref]$e)
if($e.Count){throw 'Platform syntax invalid'}
$names=@('Discovery-Key','Policy-Digest','Policy-Stamp','Policy-Signal','Policy-Legacy')
$fn=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names},$true))
if($fn.Count -ne $names.Count){throw 'Unexpected pure functions'}
$branches=@{}
foreach($mode in 'policy_signal','policy_stamp'){
  $branch=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq ('$Mode -eq '+[char]39+$mode+[char]39)},$true))
  if($branch.Count -ne 1){throw "Missing or ambiguous branch $mode"}
  $branches[$mode]=$branch[0]
}
# Every command is either a selected pure helper, built-in JSON, or a mock below.
# Static rejection before any extracted source runs, including dynamic invocation.
$allowed=$names+@('ConvertTo-Json','Policy-RegistryStamp','Policy-Status','Get-ScheduledTask','Legacy-Markers','Write-Result')
foreach($part in @($fn)+@($branches.policy_signal,$branches.policy_stamp)){
  foreach($cmd in $part.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)){
    if($cmd.GetCommandName() -notin $allowed -or $cmd.InvocationOperator -ne [Management.Automation.Language.TokenKind]::Unknown){throw "Unsafe/unmocked signal command: $($cmd.GetCommandName())"}
  }
}
function Policy-RegistryStamp {
  $script:regCalls++;if($script:errorProvider -eq 'registry'){throw 'Fixture registry inaccessible'}
  return $script:reg
}
function Policy-Status {
  $script:statusCalls++;if($script:errorProvider -eq 'status'){throw 'Fixture summary inaccessible'}
  return $script:status
}
function Get-ScheduledTask {
  [CmdletBinding()]param([string]$TaskName)
  if($TaskName -ne 'ProxyGateway-KillSwitch'){throw 'Wrong task name'}
  $script:taskCalls++;if($script:errorProvider -eq 'task'){throw 'Fixture task inaccessible'}
  return $script:tasks
}
function Legacy-Markers { $script:markerCalls++;if($script:errorProvider -eq 'markers'){throw 'Fixture legacy markers inaccessible'};return $script:marker }
function Write-Result($obj){return $obj}
# Trap direct calls even if a future branch somehow bypasses the static allowlist.
function Verified{throw 'Unexpected deep call'}
function Profiles-OK{throw 'Unexpected profile inspection'}
function Legacy{throw 'Unexpected legacy rules query'}
function Discover{throw 'Unexpected actual inventory discovery'}
foreach($f in $fn){. ([scriptblock]::Create($f.Extent.Text))}
function Reset {
  $script:d=@{chat='C:\FixtureOnly\chat.exe';chatExe=@('C:\FixtureOnly\chat.exe','C:\FixtureOnly\chat-helper.exe');chatVersion='1.2.3';anti='C:\FixtureOnly\anti.exe';antiExe=@('C:\FixtureOnly\anti.exe');antiVersion='2.3.4';chrome='C:\FixtureOnly\chrome.exe';chromeVersion='3.4.5';package='S-1-15-2-1234567'}
  $script:reg=@('local','1:1:0','local\child','2:0:22','gpo','3:0:2')
  $script:status=@('BFE','Running','MpsSvc','Running',7,0,44,1,$true,0,1,2,$true,0,1,4,$true,0,1)
  $script:tasks=@([pscustomobject]@{TaskPath='\FixtureA\';Settings=[pscustomobject]@{Enabled=$true};State='Ready'},[pscustomobject]@{TaskPath='\FixtureB\';Settings=[pscustomobject]@{Enabled=$false};State='Disabled'})
  $script:marker=$false;$script:errorProvider=''
}
function Observe([string]$mode='policy_signal',[bool]$known=$true){
  if($mode -notin 'policy_signal','policy_stamp'){throw 'Unexpected fixture mode'}
  $script:regCalls=0;$script:statusCalls=0;$script:taskCalls=0;$script:markerCalls=0
  $result=@(& ([scriptblock]::Create($branches[$mode].Extent.Text)))
  if($result.Count -ne 1 -or $result[0] -isnot [hashtable] -or !$result[0].ContainsKey('signal')){throw 'Invalid public signal shape'}
  if($known){
    if($result[0].signal -cnotmatch '^[0-9a-f]{64}$'){throw 'Malformed known signal'}
    if($script:regCalls -ne 1 -or $script:statusCalls -ne 1 -or $script:taskCalls -ne 1 -or $script:markerCalls -ne 1){throw 'Unexpected provider call count'}
  }elseif($null -ne $result[0].signal){throw 'Unknown provider yielded valid signal'}
  return $result[0].signal
}
$script:passed=0
function Check($name,$change,[bool]$changes,[bool]$policyChanges){
  Reset;$a=Observe;$stamp=Observe 'policy_stamp'
  & $change
  $b=Observe;$stamp2=Observe 'policy_stamp'
  if(($a -cne $b) -ne $changes -or ($stamp -cne $stamp2) -ne $policyChanges){throw "$name signal comparison failed"}
  $script:passed++; "PASS $name"
}
Check 'same stable inputs' {} $false $false
Check 'deep local key metadata changed' {$script:reg[3]='4:0:22'} $true $true
Check 'GPO same-count key update' {$script:reg[5]='5:0:2'} $true $true
Check 'key inserted' {$script:reg+=@('local\new','6:0:1')} $true $true
Check 'GPO removed' {$script:reg=@($script:reg[0..3])+@('absent:gpo')} $true $true
Check 'active rule count changed' {$script:status[6]=45} $true $true
Check 'service stopped' {$script:status[3]='Stopped'} $true $true
Check 'profile disabled' {$script:status[8]=$false} $true $true
Check 'active profile changed' {$script:status[4]=2} $true $true
Check 'default action changed' {$script:status[9]=1} $true $true
Check 'policy modify state changed' {$script:status[5]=1} $true $true
Check 'legacy marker appeared' {$script:marker=$true} $true $true
Check 'legacy task changed enabled' {$script:tasks[0].Settings.Enabled=$false} $true $true
Check 'enabled task ready to running is equivalent' {$script:tasks[0].State='Running'} $false $false
Check 'disabled task starts running' {$script:tasks[1].State='Running'} $true $true
Check 'legacy task removed' {$script:tasks=@($script:tasks[0])} $true $true
Check 'task ordering invariant' {$script:tasks=@($script:tasks[1],$script:tasks[0])} $false $false
Check 'same version helper added' {$script:d.chatExe+=@('C:\FixtureOnly\new-helper.exe')} $true $false
Check 'app version changed' {$script:d.antiVersion='2.3.5'} $true $false
Check 'app path changed' {$script:d.anti='C:\FixtureOnly\other.exe';$script:d.antiExe=@($script:d.anti)} $true $false
Check 'package SID changed' {$script:d.package='S-1-15-2-7654321'} $true $false
Check 'Chrome version changed' {$script:d.chromeVersion='3.4.6'} $true $false
Check 'app absence changed' {$script:d.anti=$null;$script:d.antiExe=@();$script:d.antiVersion=$null} $true $false
Check 'case and order of paths invariant' {$script:d.chatExe=@($script:d.chatExe[1].ToUpperInvariant(),$script:d.chatExe[0].ToUpperInvariant());$script:d.chat=$script:d.chat.ToUpperInvariant()} $false $false
foreach($p in 'registry','status','task','markers'){
  Reset;$script:errorProvider=$p
  if($null -ne (Observe 'policy_signal' $false) -or $null -ne (Observe 'policy_stamp' $false)){throw "Unknown $p signal not null"}
  $script:passed++;"PASS unavailable $p"
}
foreach($p in 'reg','status'){
  Reset;Set-Variable -Scope Script -Name $p -Value @()
  if($null -ne (Observe 'policy_signal' $false)){throw "Empty $p signal not null"}
  $script:passed++;"PASS empty $p"
}
Reset;$script:tasks[0].Settings.Enabled=$null
if($null -ne (Observe 'policy_signal' $false)){throw 'Malformed task yielded cacheable signal'}
$script:passed++;'PASS malformed task'
"PASS: $script:passed synthetic smart policy signal cases; real assembly + dispatch; no live Windows policy, registry, service, task, discovery or proxy calls."
