# Production startup/launch branches, strictly synthetic discovery/policy.
# Startup/manual deep verification uses 22 rule pairs; launches must never
# call NetSecurity verification. Discovery digests must match session proofs.
# The separate core Rust fixtures cover in-memory permit lifecycle.
$ErrorActionPreference='Stop'
$ps51='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$t,[ref]$e)
if($e.Count){throw 'Platform syntax invalid'}
$fn=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in @('Inspect-Protection','Discovery-Key','Discovery-Check','Policy-Digest','Policy-Signal')},$true))
if($fn.Count -ne 5){throw 'Expected shared verifier and discovery token functions'}
$branches=@{}
foreach($mode in 'inspect','launch','inventory'){
  $branch=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq ('$Mode -eq '+[char]39+$mode+[char]39)},$true))
  if($branch.Count -ne 1){throw 'Unexpected branch'}
  $branches[$mode]=$branch[0]
}
$allowed=@('Legacy','Legacy-Markers','Inspect-Protection','Discovery-Key','Discovery-Check','Policy-Digest','Policy-Signal','Policy-Stamp','Discover','Verified','Profiles-OK','Close-Verification','Any-Running','Test-Path','Get-Item','Join-Path','Set-Item','Remove-Item','Start-Process','Write-Result','ForEach-Object','Sort-Object','Select-Object','Where-Object','ConvertTo-Json')
foreach($part in @($fn)+@($branches.inspect,$branches.launch,$branches.inventory)){
  foreach($cmd in $part.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)){
    if($cmd.GetCommandName() -notin $allowed -or $cmd.InvocationOperator -ne [Management.Automation.Language.TokenKind]::Unknown){throw "Unmocked command: $($cmd.GetCommandName())"}
  }
}
$childBase=@'
$ErrorActionPreference='Stop';$port=18819
$d=@{chat='C:\FixtureOnly\chat1.exe';anti='C:\FixtureOnly\anti1.exe';chrome='C:\FixtureOnly\chrome.exe';chatExe=@(1..10|ForEach-Object{"C:\FixtureOnly\chat$_.exe"});antiExe=@(1..11|ForEach-Object{"C:\FixtureOnly\anti$_.exe"});package='S-1-15-2-1234567';chatVersion='1.2.3';antiVersion='2.3.4';chromeVersion='3.4.5'}
$d.all=$d.chatExe+$d.antiExe
$script:stampCount=0;$script:discoverCount=0
function Policy-Stamp {
 if($Mode -ne 'inspect'){throw 'Unwanted policy stamp on launch/connect'}
 $script:stampCount++;[Console]::WriteLine('STAMP')
 if($script:signalScenario -eq 'unknown' -or ($script:signalScenario -eq 'unknownBefore' -and $script:stampCount -eq 1) -or ($script:signalScenario -eq 'unknownAfter' -and $script:stampCount -eq 2)){return $null}
 if($script:signalScenario -eq 'stampChanged' -and $script:stampCount -eq 2){return ('b'*64 -join '')}
 return ('a'*64 -join '')
}
function Discover {
 if($Mode -ne 'inspect'){throw 'Unwanted extra discovery on launch/connect'}
 $script:discoverCount++;[Console]::WriteLine('DISCOVER_AGAIN')
 if($script:signalScenario -eq 'discoveryFailed'){throw 'synthetic inventory error'}
 $after=$d.Clone()
 if($script:signalScenario -eq 'inventoryChanged'){$after.antiExe+=@('C:\FixtureOnly\late-helper.exe')}
 if($script:signalScenario -eq 'versionChanged'){$after.chatVersion='1.2.4'}
 return $after
}
function Legacy {if($Mode -ne 'inspect'){throw 'Unwanted live legacy policy query'};[Console]::WriteLine('LEGACY');return $old}
function Legacy-Markers {[Console]::WriteLine('MARKERS');return $marker}
function Profiles-OK {if($Mode -ne 'inspect'){throw 'Unwanted fresh profile verification'};[Console]::WriteLine('PROFILE');return !$badProfile}
function Verified($paths,$package='',$context=$null){
  if($Mode -ne 'inspect'){throw 'Unwanted fresh rule verification'}
  if(!$context -or !$context.profiles){throw 'Verifier did not inherit shared profile check'}
  if(!$context.fixtureStarted){$context.fixtureStarted=$true;[Console]::WriteLine('INIT')}
  $target=if($paths[0] -like '*chat*'){'chatgpt'}elseif($paths[0] -like '*anti*'){'antigravity'}else{throw 'Unexpected synthetic path'}
  if(($target -eq 'chatgpt' -and $package -ne $d.package) -or ($target -eq 'antigravity' -and $package)){throw 'Invalid package scope'}
  foreach($item in $paths){[Console]::WriteLine(('PAIR '+$item))}
  if($package){[Console]::WriteLine(('PAIR package:'+$package))}
  if($badTarget -in 'unknownFirst','unknownLast','accessFirst','accessLast'){
    $isUnknown=($badTarget -like '*First' -and $target -eq 'chatgpt') -or ($badTarget -like '*Last' -and $target -eq 'antigravity')
    $script:storeCode=if($isUnknown){if($badTarget -like 'access*'){26}else{29}}else{25}
    $script:verifyStore=if($isUnknown){'PersistentStore'}else{'ActiveStore'}
    $script:verifyReason=if($isUnknown){if($script:storeCode -eq 26){'access'}else{'query_failed'}}else{'mismatch'}
    return $false
  }
  if($target -eq $badTarget){$script:storeCode=25;$script:verifyStore='ActiveStore';$script:verifyReason='mismatch';return $false}
  $script:verifiedDone+=@($paths).Count+[int][bool]$package
  return $true
}
function Close-Verification($context){if($Mode -ne 'inspect'){throw 'Unwanted verifier context'};[Console]::WriteLine('CLOSE')}
function Any-Running {return $alreadyRunning}
function Join-Path {param($Path,$ChildPath) 'C:\FixtureOnly\ChromeProxy'}
function Test-Path {param($LiteralPath) $true}
function Get-Item {param($LiteralPath) [pscustomobject]@{Attributes=[IO.FileAttributes]::Directory}}
function Set-Item {param($Path,$Value) if($Path -notlike 'Env:*'){throw 'fixture refused mutation'}}
function Remove-Item {[CmdletBinding()]param($Path) if($Path -notlike 'Env:*'){throw 'fixture refused mutation'}}
function Start-Process {
 [CmdletBinding()]param($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle)
 if($startFails){throw 'synthetic Start-Process error'}
 if($FilePath -ne $d.chat -and $FilePath -ne $d.anti -and $FilePath -ne $d.chrome){throw 'Unexpected launch path'}
 $required=@('--proxy-server=http://127.0.0.1:18819','--proxy-bypass-list=<-loopback>','--disable-quic','--force-webrtc-ip-handling-policy=disable_non_proxied_udp')
 foreach($arg in $required){if($ArgumentList -notcontains $arg){throw 'missing launch guard'}}
 if($ArgumentList -contains '--no-proxy-server' -or ($ArgumentList -join ';') -match 'direct://'){throw 'direct fallback'}
 [Console]::WriteLine('START')
}
function Write-Result($obj){[Console]::WriteLine(('RESULT '+($obj|ConvertTo-Json -Compress)));exit 0}
'@
$setKeys=@'
$env:PM_VERIFIED_CHAT=Discovery-Key $d 'chatgpt'
$env:PM_VERIFIED_ANTI=Discovery-Key $d 'antigravity'
$env:PM_VERIFIED_CHROME=Discovery-Key $d 'chrome'
foreach($k in @($env:PM_VERIFIED_CHAT,$env:PM_VERIFIED_ANTI,$env:PM_VERIFIED_CHROME)){
 if($k -notmatch '^[a-f0-9]{64}$'){throw 'invalid discovery token'}
}
'@
function Case($name,$mode,$target,$legacy,$parallel,$badTarget,$badProfile,$expectedCode,$pairCount,$shouldStart,$beforeProof='',$afterProof='',$signalScenario=''){
 $cfg='$Mode="'+$mode+'";$Target="'+$target+'";$old=$'+$legacy.ToString().ToLowerInvariant()+';$Parallel=$'+$parallel.ToString().ToLowerInvariant()+';$badTarget="'+$badTarget+'";$badProfile=$'+$badProfile.ToString().ToLowerInvariant()+';$alreadyRunning=$false;$startFails=$false;$marker=$false;'
 $cfg+='$signalScenario="'+$signalScenario+'";'
 $keycode=if($mode -ne 'inspect'){$setKeys}else{''}
 $code=@($childBase,($fn.Extent.Text -join [Environment]::NewLine),$cfg,$beforeProof,$keycode,$afterProof,$branches[$mode].Extent.Text,'exit 0') -join [Environment]::NewLine
 $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
 $savedEap=$ErrorActionPreference;try{$ErrorActionPreference='SilentlyContinue';$out=@(& $ps51 -NoProfile -NonInteractive -EncodedCommand $encoded 2>$null)}finally{$ErrorActionPreference=$savedEap}
 if($LASTEXITCODE -ne $expectedCode){throw "$name exit $LASTEXITCODE expected $expectedCode"}
 $pairs=@($out | Where-Object {$_ -like 'PAIR *'})
 $init=@($out | Where-Object {$_ -eq 'INIT'}).Count
 $profiles=@($out | Where-Object {$_ -eq 'PROFILE'}).Count
 $legacyQueries=@($out | Where-Object {$_ -eq 'LEGACY'}).Count
 $markers=@($out | Where-Object {$_ -eq 'MARKERS'}).Count
 $starts=@($out | Where-Object {$_ -eq 'START'}).Count
 $stamps=@($out | Where-Object {$_ -eq 'STAMP'}).Count
 $discoveries=@($out | Where-Object {$_ -eq 'DISCOVER_AGAIN'}).Count
 if($mode -eq 'inspect'){
   $expectedStamps=if($signalScenario -eq 'discoveryFailed'){1}else{2}
   if($stamps -ne $expectedStamps -or $discoveries -ne 1){throw "$name incorrect pre/post policy snapshot counts"}
 }elseif($stamps -ne 0 -or $discoveries -ne 0){throw "$name unexpected signal/deep revalidation in launch/connect"}
 if($pairs.Count -ne $pairCount -or @($pairs|Sort-Object -Unique).Count -ne $pairs.Count){throw "$name duplicated/missing rule pair"}
 if($init -ne [int]($pairCount -gt 0) -or $profiles -gt 1){throw "$name context/profile duplicated"}
 if($pairCount -and $profiles -ne 1){throw "$name missing profile check"}
 if($mode -ne 'inspect' -and ($profiles -ne 0 -or $legacyQueries -ne 0 -or $markers -gt 1)){throw "$name unwanted policy check during launch"}
 if($starts -ne [int]$shouldStart){throw "$name unexpected mocked launch"}
 $records=@($out | Where-Object {$_ -like 'RESULT *'})
 if($mode -eq 'inspect' -and $expectedCode -eq 0){
   if($records.Count -ne 1 -or $legacyQueries -ne 1){throw "$name expected result"}
   $obj=$records[0].Substring(7)|ConvertFrom-Json
      $rejected=$signalScenario -in 'stampChanged','inventoryChanged','versionChanged','discoveryFailed'
   if($rejected){
     if($obj.configured -or $obj.chatReady -or $obj.antiReady -or $obj.parallel -or $obj.verificationCode -ne 29){throw "$name accepted concurrent change or discovery failure"}
   }
   if($signalScenario){
     if($null -ne $obj.policySignal -or $null -ne $obj.policyStamp){throw "$name issued durable signal after unknown/change"}
   }elseif($obj.policySignal -cnotmatch '^[a-f0-9]{64}$' -or $obj.policyStamp -cnotmatch '^[a-f0-9]{64}$'){throw "$name missing stable policy proof"}
   if(!$rejected -and $pairCount -and !$badTarget -and !$badProfile -and (!$obj.configured -or !$obj.chatReady -or !$obj.antiReady)){throw "$name false returned verdict"}
   if(!$pairCount -and $obj.configured){throw "$name false positive when no rules checked"}
   if($badTarget -eq 'chatgpt' -and $obj.chatReady){throw "$name reused failed verdict"}
   if($badTarget -in 'unknownFirst','unknownLast','accessFirst','accessLast'){
     $expectedUncertainty=if($badTarget -like 'access*'){26}else{29}
     if($obj.configured -or $obj.chatReady -or $obj.antiReady -or $obj.verificationCode -ne $expectedUncertainty -or $obj.verificationStore -ne 'PersistentStore'){throw "$name lost earlier/later uncertainty"}
   }
   if($obj.chatIdentity -notmatch '^[a-f0-9]{64}$' -or $obj.antiIdentity -notmatch '^[a-f0-9]{64}$' -or $obj.chromeIdentity -notmatch '^[a-f0-9]{64}$'){throw "$name missing identity proof"}
 }elseif($expectedCode -ne 0 -and $records.Count){throw "$name unexpected success data"}
 "$name : deepPairs=$($pairs.Count), contexts=$init, profiles=$profiles, legacyQueries=$legacyQueries, cheapMarkers=$markers, start=$starts, exit=$expectedCode"
}
# Startup and manual explicit verification use fresh deep inspection each time.
Case 'startup, no legacy' inspect '' $false $false '' $false 0 22 $false
Case 'startup, migrated' inspect '' $true $true '' $false 0 22 $false
Case 'startup, legacy blocked' inspect '' $true $false '' $false 0 0 $false
Case 'manual recheck sees rule loss' inspect '' $false $false chatgpt $false 0 22 $false
Case 'fresh profile disabled' inspect '' $false $false '' $true 0 0 $false
Case 'earlier unknown is not overwritten by later mismatch' inspect '' $false $false unknownFirst $false 0 22 $false
Case 'later unknown dominates earlier mismatch' inspect '' $false $false unknownLast $false 0 22 $false
Case 'earlier access denied dominates later mismatch' inspect '' $false $false accessFirst $false 0 22 $false
Case 'later access denied dominates earlier mismatch' inspect '' $false $false accessLast $false 0 22 $false
# Actual 22-pair full verification may yield a current-session permit despite
# an unavailable quick provider, but never a reusable persisted signal.
Case 'full succeeds, both signals unknown' inspect '' $false $false '' $false 0 22 $false '' '' 'unknown'
Case 'full succeeds, initial signal unavailable' inspect '' $false $false '' $false 0 22 $false '' '' 'unknownBefore'
Case 'full succeeds, final signal unavailable' inspect '' $false $false '' $false 0 22 $false '' '' 'unknownAfter'
Case 'policy stamp changed during full verification' inspect '' $false $false '' $false 0 22 $false '' '' 'stampChanged'
Case 'inventory updated during full verification' inspect '' $false $false '' $false 0 22 $false '' '' 'inventoryChanged'
Case 'app version updated during full verification' inspect '' $false $false '' $false 0 22 $false '' '' 'versionChanged'
Case 'fresh post-verification discovery throws' inspect '' $false $false '' $false 0 22 $false '' '' 'discoveryFailed'
# These launch cases intentionally generate a synthetic accepted proof before
# launch; test lifecycle/ready gates in Rust. Here even a single deep call fails.
Case 'ChatGPT with session proof' launch chatgpt $false $false '' $false 0 0 $true
Case 'Anti with session proof' launch antigravity $false $false '' $false 0 0 $true
Case 'second call, Chrome with session proof' launch chrome $false $false '' $false 0 0 $true
Case 'migrated ChatGPT with session proof' launch chatgpt $true $true '' $false 0 0 $true
Case 'migrated Anti with session proof' launch antigravity $true $true '' $false 0 0 $true
Case 'migrated Chrome with session proof' launch chrome $true $true '' $false 0 0 $true
Case 'absence known at startup, Chrome only' launch chrome $false $false '' $false 0 0 $true '$d.chat=$null;$d.anti=$null;$d.chatExe=@();$d.antiExe=@();$d.package=$null;$d.chatVersion=$null;$d.antiVersion=$null;$d.all=@()'
Case 'absent startup proof' launch chatgpt $false $false '' $false 30 0 $false '' '$env:PM_VERIFIED_CHAT=""'
Case 'malformed other app proof' launch chatgpt $false $false '' $false 30 0 $false '' '$env:PM_VERIFIED_ANTI="invalid"'
Case 'selected executable inventory changed' launch chatgpt $false $false '' $false 30 0 $false '' '$d.chatExe+=@("C:\FixtureOnly\newhelper.exe")'
Case 'other executable inventory changed' launch chatgpt $false $false '' $false 30 0 $false '' '$d.antiExe+=@("C:\FixtureOnly\newhelper.exe")'
Case 'same paths but version changed' launch antigravity $false $false '' $false 30 0 $false '' '$d.chatVersion="1.2.4"'
Case 'package SID changed' launch antigravity $false $false '' $false 30 0 $false '' '$d.package="S-1-15-2-98765"'
Case 'Chrome inventory changed' launch chrome $false $false '' $false 30 0 $false '' '$d.chromeVersion="3.4.6"'
Case 'order/case only inventory same' launch chatgpt $false $false '' $false 0 0 $true '' '$d.chatExe=@($d.chatExe|Sort-Object -Descending|ForEach-Object{$_.ToUpperInvariant()})'
Case 'old gateway marker appeared' launch chrome $false $false '' $false 11 0 $false '' '$marker=$true'
Case 'application already running' launch chatgpt $false $false '' $false 10 0 $false '' '$alreadyRunning=$true;'
Case 'mocked process launch denied' launch chatgpt $false $false '' $false 31 0 $false '' '$startFails=$true;'
Case 'connect with valid discovery proof' inventory '' $false $false '' $false 0 0 $false
Case 'connect with migrated proof' inventory '' $true $true '' $false 0 0 $false
Case 'connect proof missing' inventory '' $false $false '' $false 30 0 $false '' '$env:PM_VERIFIED_CHAT=""'
Case 'connect proof changed' inventory '' $false $false '' $false 30 0 $false '' '$d.antiExe+=@("C:\FixtureOnly\newhelper.exe")'
Case 'connect old gateway marker appeared' inventory '' $false $false '' $false 11 0 $false '' '$marker=$true'
'PASS: fresh 22-pair full checks, stable pre/post signal proof, unknown/change handling, zero deep launch/connect queries, exact inventory guard and no mocked fallback. No live firewall or application accessed.'
