# Only the setup branch, with synthetic discovery and every policy operation mocked.
$ErrorActionPreference='Stop'
$file=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
$branch=@($ast.FindAll({param($n)
  $n -is [System.Management.Automation.Language.IfStatementAst] -and
  $n.Clauses[0].Item1.Extent.Text -eq '$Mode -eq ''setup'''
},$true))
if($errors.Count -or $branch.Count -ne 1){throw 'Invalid setup source'}
$allowed=@('Admin-Only','Legacy','Any-Running','Profiles-OK','Rule-Name','Rule-OK',
 'Get-NetFirewallRule','New-NetFirewallRule','Remove-NetFirewallRule','Verified','Out-Null')
foreach($cmd in $branch[0].FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
  if($cmd.GetCommandName() -notin $allowed -or $cmd.InvocationOperator -ne 'Unknown'){throw 'Unmocked setup command'}
}
$body=[scriptblock]::Create(($branch[0].Extent.Text -replace '\bexit ','return '))
$Mode='setup';$Parallel=$true;$group='fixture'
$d=@{all=@('mock.exe');package='mock-package'}
$addresses=@('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::/1','8000::/1')
function Admin-Only {}
function Legacy {$true}
function Any-Running($paths,$includeServices){$case -eq 10 -or ($includeServices -and $case -in 125,128,129)}
function Profiles-OK {$case -ne 14}
function Rule-Name($path){$path}
function Rule-OK {$false}
function Get-NetFirewallRule {if($case -eq 21){'mock-conflict'}}
function New-NetFirewallRule {
  param($Program,$Package,$RemoteAddress)
  if(($RemoteAddress -join ',') -ne ($addresses -join ',')){throw 'Invalid fixture addresses'}
  if($case -eq 27){Write-Error -ErrorId 'Windows System Error 0x80070057' -Message 'One or more address prefixes are invalid'}
  if($case -eq 26){Write-Error -ErrorId 'Windows System Error 0x80070005' -Message 'Access denied'}
  if(($case -eq 22 -and $Program) -or ($case -eq 23 -and $Package)){throw 'Cannot create'}
  $script:added++
}
function Remove-NetFirewallRule {$script:removed++}
function Verified {$script:storeCode=$case%100;return $case -eq 0}
foreach($case in 0,10,14,21,22,23,24,25,26,27,28,29,125,128,129){
  $script:added=0;$script:removed=0
  $result=& $body
  if($result -ne $case){throw "Expected $case, got $result"}
  if($case -in 0,125,128,129){
    if($added -ne 2 -or $removed){throw "Bad retained count $case"}
  }elseif($added -ne $removed){throw "Bad rollback $case"}
}
'PASS 15 synthetic setup and rollback scenarios'
