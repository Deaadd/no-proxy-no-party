# Mock-only read-only legacy inspection. Never queries actual firewall/tasks/processes.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$t=$null;$e=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$t,[ref]$e)
if($e.Count){throw 'Invalid PowerShell source'}
$branch=@($ast.FindAll({param($n)
 $n -is [System.Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$Mode -eq ''migration_inspect'''
},$true))
if($branch.Count -ne 1){throw 'Unexpected branch'}
$allowed=@('Legacy','Get-NetFirewallRule','Get-NetFirewallApplicationFilter','Get-ScheduledTask','Select-Object','Join-Path','Any-Running','Write-Result','Old-Gateway-Running','Test-Path')
foreach($cmd in $branch[0].FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
 $name=$cmd.GetCommandName()
 if(!$name -or $name -notin $allowed -or $cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw "Unexpected command: $name"}
}
$sourceBranch=$branch[0].Extent.Text
$childBase=@'
$ErrorActionPreference="Stop"
$Mode="migration_inspect"
$d=@{all=@("C:\FixtureOnly\ChatGPT.exe","C:\FixtureOnly\Antigravity.exe")}
$script:flags=@{legacy=$false;task=$false;taskRunning=$false;taskEnabled=$false;gateway=$false;apps=$false;flag=$false;startup=$false;activeCount=0}
$script:rules=@()
function Rule([string]$program,[string]$direction="Outbound",[string]$action="Block",[string]$package="Any"){
 [pscustomobject]@{Direction=$direction;Action=$action;Application=[pscustomobject]@{Program=$program;Package=$package}}
}
function Legacy{return $script:flags.legacy}
function Get-NetFirewallRule {
 [CmdletBinding()]param([string]$DisplayGroup,[string]$PolicyStore)
 if($DisplayGroup -ne "ProxyGateway-KillSwitch" -or $PolicyStore -notin @("PersistentStore","ActiveStore")){throw "wrong rule inventory scope"}
 if($PolicyStore -eq "PersistentStore"){return $script:rules}
 for($i=0;$i -lt $script:flags.activeCount;$i++){[pscustomobject]@{Name="FixtureActiveOnly"}}
}
function Get-NetFirewallApplicationFilter {
 [CmdletBinding()]param([Parameter(ValueFromPipeline)]$Rule)
 process {return $Rule.Application}
}
function Get-ScheduledTask {
 [CmdletBinding()]param([string]$TaskName)
 if($TaskName -ne "ProxyGateway-KillSwitch"){throw "wrong task scope"}
 if($script:flags.task){[pscustomobject]@{State=if($script:flags.taskRunning){"Running"}else{"Ready"};Settings=[pscustomobject]@{Enabled=$script:flags.taskEnabled}}}
}
function Any-Running($paths){
 if($paths.Count -ne 2 -or $paths[0] -ne "C:\FixtureOnly\ChatGPT.exe"){throw "wrong protected-app scope"}
 return $script:flags.apps
}
function Old-Gateway-Running{return $script:flags.gateway}
function Test-Path {param([string]$LiteralPath)
 if($LiteralPath.EndsWith("\proxy-gateway\enabled.flag")){return $script:flags.flag}
 if($LiteralPath.EndsWith("\ProxyGateway.lnk")){return $script:flags.startup}
 throw "unexpected unmocked file check"
}
function Write-Result($obj){$obj|ConvertTo-Json -Compress;exit 0}
'@
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$pass=0;$fail=0
function Check([string]$name,[string]$setup,[hashtable]$expected){
 try{
  $code=$childBase+[Environment]::NewLine+$setup+[Environment]::NewLine+$sourceBranch
  $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
  $output=@(& $ps -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>$null)
  if($LASTEXITCODE -ne 0 -or $output.Count -ne 1){throw "failed read-only assessment: $LASTEXITCODE"}
  $j=$output[0]|ConvertFrom-Json
  $baseline=@{present=$false;ruleCount=0;activeRuleCount=0;uncovered=0;unknown=0;taskPresent=$false;taskRunning=$false;taskEnabled=$false;gatewayRunning=$false;appsRunning=$false;flagPresent=$false;startupPresent=$false}
  foreach($key in $expected.Keys){$baseline[$key]=$expected[$key]}
  foreach($key in $baseline.Keys){if($j.$key -ne $baseline[$key]){throw "wrong field $key expected $($baseline[$key]) actual $($j.$key)"}}
  $script:pass++; "PASS $name"
 }catch{$script:fail++; "FAIL $name : $($_.Exception.Message)"}
}
Check 'no legacy state' '' @{}
Check 'exact known targets counted as discovery-covered' '$script:flags.legacy=$true;$script:rules=@((Rule $d.all[0]),(Rule $d.all[1]));$script:flags.activeCount=2' @{present=$true;ruleCount=2;activeRuleCount=2}
Check 'known discovery is case-insensitive' '$script:flags.legacy=$true;$script:rules=@((Rule $d.all[0].ToUpperInvariant()));$script:flags.activeCount=1' @{present=$true;ruleCount=1;activeRuleCount=1}
Check 'uncovered helper and missing active store separately counted' '$script:flags.legacy=$true;$script:rules=@((Rule $d.all[0]),(Rule "C:\FixtureOnly\Codex\helper.exe"));$script:flags.activeCount=1' @{present=$true;ruleCount=2;activeRuleCount=1;uncovered=1}
Check 'unknown or non-block / non-executable filter not misclassified as covered' '$script:flags.legacy=$true;$script:rules=@((Rule "Any"),(Rule ""), (Rule $d.all[0] "Inbound"),(Rule $d.all[1] "Outbound" "Allow"),(Rule $d.all[0] "Outbound" "Block" "S-1-15-2-42"));$script:flags.activeCount=3' @{present=$true;ruleCount=5;activeRuleCount=3;unknown=5}
Check 'running task and gateway, protected apps and legacy startup/flag are distinct blockers' '$script:flags.legacy=$true;$script:flags.task=$true;$script:flags.taskRunning=$true;$script:flags.taskEnabled=$true;$script:flags.gateway=$true;$script:flags.apps=$true;$script:flags.flag=$true;$script:flags.startup=$true' @{present=$true;taskPresent=$true;taskRunning=$true;taskEnabled=$true;gatewayRunning=$true;appsRunning=$true;flagPresent=$true;startupPresent=$true}
Check 'enabled ready task still exists even with stopped gateway' '$script:flags.legacy=$true;$script:flags.task=$true;$script:flags.taskEnabled=$true' @{present=$true;taskPresent=$true;taskEnabled=$true}
Check 'disabled task and old flag/startup recorded' '$script:flags.legacy=$true;$script:flags.task=$true;$script:flags.flag=$true;$script:flags.startup=$true' @{present=$true;taskPresent=$true;flagPresent=$true;startupPresent=$true}
"$pass/$($pass+$fail) PASS, $fail failed. Mock legacy inventory only, no policy/task/process/file queried or modified."
exit [int]($fail -gt 0)
