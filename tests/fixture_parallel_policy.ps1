# Evaluate only the inspection decision with synthetic discovery and policy.
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
$branch=@($ast.FindAll({param($n)
  $n -is [System.Management.Automation.Language.IfStatementAst] -and
  $n.Clauses[0].Item1.Extent.Text -eq '$Mode -eq ''inspect'''
},$true))
if($errors.Count -or $branch.Count -ne 1){throw 'Unexpected inspection branch'}
$inspect=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Inspect-Protection'},$true))
if($inspect.Count -ne 1){throw 'Unexpected inspection function'}
$key=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Discovery-Key'},$true))
if($key.Count -ne 1){throw 'Unexpected discovery key function'}
$hint=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Policy-Digest','Policy-Signal'},$true))
if($hint.Count -ne 2){throw 'Unexpected hint functions'}
foreach($cmd in @($branch[0].FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true))+@($inspect[0].FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true))+@($key[0].FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true))+@($hint|ForEach-Object{$_.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)})){
  if($cmd.GetCommandName() -notin @('Legacy','Profiles-OK','Verified','Write-Result','Inspect-Protection','Close-Verification','Discovery-Key','ConvertTo-Json','Policy-Stamp','Policy-Signal','Policy-Digest','Discover') -or
      $cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw 'Unmocked command'}
}
. ([scriptblock]::Create($key[0].Extent.Text))
. ([scriptblock]::Create(($hint.Extent.Text -join [Environment]::NewLine)))
. ([scriptblock]::Create($inspect[0].Extent.Text))
$body=[scriptblock]::Create($branch[0].Extent.Text)
$Mode='inspect'
$script:stamps=[Collections.Queue]::new();$script:afterDiscovery=$null
function Policy-Stamp {if($script:stamps.Count){return $script:stamps.Dequeue()};return ('a'*64)}
function Discover {if($script:afterDiscovery){return $script:afterDiscovery};return $d}
function Legacy {return $old}
function Profiles-OK {return $healthy}
function Close-Verification($context){}
function Verified($paths,$package,$context){
  if(!$paths){return $false}
  if($paths[0] -eq 'chat.exe'){
    if($package -ne 'mock-sid'){throw 'Missing package check'}
    if($chatCode){
      $script:storeCode=$chatCode;$script:verifyStore='PersistentStore';$script:verifyReason='query_failed'
      return $false
    }
    return $chatOK
  }
  if($paths[0] -eq 'anti.exe'){
    if($antiCode){$script:storeCode=$antiCode;$script:verifyStore='ActiveStore';$script:verifyReason='missing';return $false}
    return $antiOK
  }
  throw 'Unexpected target'
}
function Write-Result($obj){return $obj}
$count=0
foreach($mask in 0..127){
  $old=[bool]($mask -band 1);$Parallel=[bool]($mask -band 2);$healthy=[bool]($mask -band 4)
  $hasChat=[bool]($mask -band 8);$hasAnti=[bool]($mask -band 16)
  $chatOK=[bool]($mask -band 32);$antiOK=[bool]($mask -band 64)
  $d=@{chat=$null;anti=$null;chatExe=@();antiExe=@();package='mock-sid'}
  if($hasChat){$d.chat='chat.exe';$d.chatExe=@('chat.exe')}
  if($hasAnti){$d.anti='anti.exe';$d.antiExe=@('anti.exe')}
  $s=& $body
  foreach($id in $s.chatIdentity,$s.antiIdentity,$s.chromeIdentity,$s.policySignal,$s.policyStamp){if($id -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid volatile inventory digest'}}
  $installed=[int]$hasChat+[int]$hasAnti
  $protected=[int]($hasChat -and $chatOK)+[int]($hasAnti -and $antiOK)
  $blocked=$old -and (!$Parallel -or !$healthy -or !$installed -or $installed -ne $protected)
  if(!$s -or $s.legacy -ne $blocked -or $s.parallel -ne ($old -and !$blocked) -or
     $s.configured -ne (!$blocked -and $healthy -and $protected -gt 0) -or
     $s.chatReady -ne (!$blocked -and $healthy -and $hasChat -and $chatOK) -or
     $s.antiReady -ne (!$blocked -and $healthy -and $hasAnti -and $antiOK)){throw "Incorrect decision in case $mask"}
  $count++
}
"PASS $count inspection decisions using only synthetic policy and discovery."

# Unknown observation takes precedence over a later known mismatch or missing
# main executable; readiness of the independently checked target remains accurate.
$old=$false;$Parallel=$false;$healthy=$true;$chatOK=$true;$antiOK=$true
$d=@{chat='chat.exe';anti='anti.exe';chrome='chrome.exe';chatExe=@('chat.exe');antiExe=@('anti.exe');package='mock-sid'}
foreach($pair in @(@(29,24,29),@(28,25,28),@(26,24,26),@(24,29,29),@(28,29,28),@(29,0,29))){
  $chatCode=$pair[0];$antiCode=$pair[1];$r=& $body
  if($r.verificationCode -ne $pair[2] -or $r.chatReady -or $r.antiReady -ne ($antiCode -eq 0)){throw "Unknown inspection masked: $($pair -join '/')"}
  if($chatCode -in 26,28,29 -and ($r.verificationStore -ne 'PersistentStore' -or $r.verificationReason -ne 'query_failed')){throw 'Later observation replaced unknown diagnostic'}
}
$chatCode=29;$antiCode=0;$d.antiExe=@()
$r=& $body
if($r.verificationCode -ne 29 -or $r.verificationStore -ne 'PersistentStore' -or $r.verificationReason -ne 'query_failed'){throw 'Missing second inventory masked first provider error'}
'PASS 7 unknown-observation priority scenarios (synthetic only)'

# Verification and a durable *hint* must describe the same observed interval.
$chatCode=0;$antiCode=0;$d.antiExe=@('anti.exe')
foreach($v in @('a','b')){$script:stamps.Enqueue(($v*64))}
$r=& $body
if($r.verificationCode -ne 29 -or $r.configured -or $r.policySignal -or $r.policyStamp){throw 'Changed policy paired with old strict verification'}
$script:stamps.Enqueue($null);$script:stamps.Enqueue(('a'*64))
$r=& $body
if(!$r.chatReady -or !$r.antiReady -or $r.policySignal -or $r.policyStamp){throw 'Unknown hint persisted or invalidated strict full result'}
$script:afterDiscovery=$d.Clone();$script:afterDiscovery.chatExe=@('chat.exe','new-helper.exe')
$script:stamps.Enqueue($null);$script:stamps.Enqueue($null)
$r=& $body
if($r.configured -or $r.verificationCode -ne 29 -or $r.policySignal){throw 'Fresh changed app inventory was ignored'}
$script:afterDiscovery=$null
$r=& $body
if(!$r.configured -or $r.policySignal -cnotmatch '^[0-9a-f]{64}$' -or $r.policyStamp -ne ('a'*64)){throw 'Stable proof not paired'}
'PASS 4 stable/changed/unknown pre/post durable-hint cases'
