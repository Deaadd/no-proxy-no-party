# Independent rule verifier fixture. Only selected functions are extracted from
# source AST; no top-level platform script, registry, firewall query or mutation.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Platform PowerShell syntax invalid'}
$selected=@('Rule-Name','Profiles-OK','Rule-OK','Test-Rule','Verified','Close-Verification','Any-Running')
$defs=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $selected},$true))
if($defs.Count -ne $selected.Count){throw 'Verifier symbols changed; adapt fixture before execution'}
# Refuse to execute any new/unmocked command, including all policy mutators.
$allowed=@('Get-Service','Get-NetFirewallProfile','Get-NetFirewallRule',
  'Get-NetFirewallApplicationFilter','Get-NetFirewallAddressFilter','Get-NetFirewallPortFilter',
  'Get-NetFirewallServiceFilter','Get-NetFirewallInterfaceTypeFilter','Get-NetFirewallInterfaceFilter',
  'Get-NetFirewallSecurityFilter','Get-Process','Compare-Object','Sort-Object','ForEach-Object',
  'Rule-Name','Rule-OK','Profiles-OK','Test-Rule','Test-Pairs','Close-Verification','Measure-RuleEvidence')
foreach($def in $defs){
  foreach($cmd in $def.FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
    $name=$cmd.GetCommandName()
    if(!$name -or $name -notin $allowed){throw "Refusing unexpected command in synthetic fixture: $name"}
    if($cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw 'Refusing dynamic invocation'}
  }
}
$group='ProxyManager-v1-8c3eca73'
$prefix='ProxyManager-v1-8c3eca73-'
$addresses=@('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::/1','8000::/1')
$path='C:\FixtureOnly\app.exe'
$package='S-1-15-2-1234567-7654321'
$script:F=@{}
function Reset-Fixture {
  $script:F=@{
    ServiceStatus='Running';ProfileEnabled='True';PolicyMerge='NotConfigured';ProfileCount=3
    MissingStore='';MissingPackageStore='';PackageId=$package;PackageProgram='Any';PackageFilter=$package;Rule=@{Group=$group;Enabled='True';Direction='Outbound';Action='Block';Profile='Any'}
    Program=$path;Package='Any';LocalAddress=@('Any');RemoteAddress=@($addresses)
    Protocol='Any';LocalPort='Any';RemotePort='Any';Service='Any';InterfaceType='Any';InterfaceAlias='Any'
    Security=@{Authentication='NotRequired';Encryption='NotRequired';LocalUser='Any';RemoteUser='Any';RemoteMachine='Any';OverrideBlockRules='False'}
    Process=@();Paths=@($path);Calls=0;FilterCalls=0;ProfileCalls=0;Duplicate='';MissingSecurity='';DuplicateSecurity='';WrongActiveLast=$false;PartialFailure=$false;Noise=0
  }
}
function Get-Service {param($Name) [pscustomobject]@{Status=$script:F.ServiceStatus}}
function Get-NetFirewallProfile {param($PolicyStore) $script:F.ProfileCalls++;1..$script:F.ProfileCount|ForEach-Object{[pscustomobject]@{Name=@('Domain','Private','Public')[($_-1)%3];Enabled=$script:F.ProfileEnabled;AllowLocalFirewallRules=$script:F.PolicyMerge;DisabledInterfaceAliases=$script:F.Excluded}}}
function Get-NetFirewallRule {
  [CmdletBinding()]param([string]$Name,[string]$PolicyStore)
  $script:F.Calls++
  foreach($entry in @($script:F.Paths)+@('package:'+$script:F.PackageId)){
    $id=Rule-Name $entry;if($id -notlike $Name){continue}
    $isPackage=$entry.StartsWith('package:')
    if(($isPackage -and $script:F.MissingPackageStore -eq $PolicyStore) -or (!$isPackage -and $script:F.MissingStore -eq $PolicyStore)){continue}
    $r=[pscustomobject]@{};foreach($kv in $script:F.Rule.GetEnumerator()){$r|Add-Member -NotePropertyName $kv.Key -NotePropertyValue $kv.Value}
    $r|Add-Member -NotePropertyName Name -NotePropertyValue $id
    $r|Add-Member -NotePropertyName FixturePackage -NotePropertyValue $isPackage
    $r|Add-Member -NotePropertyName FixturePath -NotePropertyValue $entry
    $r|Add-Member -NotePropertyName FixtureStore -NotePropertyValue $PolicyStore
    $r;if($script:F.Duplicate -eq $PolicyStore){$r}
  }
  for($ix=0;$ix -lt $script:F.Noise;$ix++){[pscustomobject]@{Name="unrelated-$ix"}}
  if($script:F.PartialFailure -and $PolicyStore -eq 'ActiveStore'){throw 'partial provider failure'}
}

function Get-NetFirewallApplicationFilter {
  param([Parameter(ValueFromPipeline)]$InputObject,[string]$PolicyStore)
  process{$script:F.FilterCalls++;if($InputObject.FixtureStore -ne $PolicyStore){throw 'wrong store'}; if($InputObject.FixturePackage){[pscustomobject]@{Program=$script:F.PackageProgram;Package=$script:F.PackageFilter}}else{[pscustomobject]@{Program=$(if($script:F.Paths.Count -gt 1){$InputObject.FixturePath}else{$script:F.Program});Package=$script:F.Package}}}
}
function Get-NetFirewallAddressFilter {
  param([Parameter(ValueFromPipeline)]$InputObject,[string]$PolicyStore)
  process{[pscustomobject]@{LocalAddress=$script:F.LocalAddress;RemoteAddress=$script:F.RemoteAddress}}
}
function Get-NetFirewallPortFilter {
  param([Parameter(ValueFromPipeline)]$InputObject,[string]$PolicyStore)
  process{[pscustomobject]@{Protocol=$script:F.Protocol;LocalPort=$script:F.LocalPort;RemotePort=$script:F.RemotePort}}
}
function Get-NetFirewallServiceFilter {
  param([Parameter(ValueFromPipeline)]$InputObject,[string]$PolicyStore)
  process{[pscustomobject]@{Service=$script:F.Service}}
}
function Get-NetFirewallInterfaceTypeFilter {
  param([Parameter(ValueFromPipeline)]$InputObject,[string]$PolicyStore)
  process{[pscustomobject]@{InterfaceType=$script:F.InterfaceType}}
}
function Get-NetFirewallInterfaceFilter {
  param([Parameter(ValueFromPipeline)]$InputObject,[string]$PolicyStore)
  process{[pscustomobject]@{InterfaceAlias=$script:F.InterfaceAlias}}
}
function Get-NetFirewallSecurityFilter {
  param([Parameter(ValueFromPipeline)]$InputObject,[string]$PolicyStore)
  process{
    if($PolicyStore -eq $script:F.MissingSecurity){return}
    if($PolicyStore -eq 'ActiveStore' -and $script:F.WrongActiveLast -and $InputObject.FixturePath -eq $script:F.Paths[-1]){
      $val=$script:F.Security.Clone();$val.RemoteUser='unexpected';[pscustomobject]$val;return
    }
    [pscustomobject]$script:F.Security;if($PolicyStore -eq $script:F.DuplicateSecurity){[pscustomobject]$script:F.Security}
  }
}
function Get-Process {[CmdletBinding()]param() $script:F.Process}
# Dispatch under the test process so every association still uses the in-memory mocks.
function Test-Pairs($items,$context){
  foreach($q in $items){foreach($store in 'PersistentStore','ActiveStore'){
    if(!(Test-Rule $q[$store] $q.path $q.pkg $store $group $addresses)){$script:storeCode=if($store -eq 'ActiveStore'){25}else{24};$script:verifyStore=$store;$script:verifyReason=$script:ruleReason;return $false}
  }};return $true
}
# Explicitly only approved, allowlisted definitions, never top-level script.
. ([scriptblock]::Create(($defs.Extent.Text -join [Environment]::NewLine)))
$script:passed=0;$script:failed=0
function Check([string]$name,[scriptblock]$test){
  Reset-Fixture
  try{
    if(!(& $test)){throw 'unexpected result'}
    $script:passed++; "PASS $name"
  }catch{
    $script:failed++; "FAIL $name : $($_.Exception.Message)"
  }
}
Check 'exact persistent and active rules allowed' { Verified @($path) }
Check 'exact package and executable both stores accepted' { Verified @($path) $package }
Check 'excluded tunnel interface fails closed on full verifier' {$script:F.Excluded='tun0';!(Verified @($path))}
Check 'missing persistent package rule denied' {$script:F.MissingPackageStore='PersistentStore';!(Verified @($path) $package)}
Check 'missing active package rule denied' {$script:F.MissingPackageStore='ActiveStore';!(Verified @($path) $package)}
Check '28 signed targets, 37 unrelated, two store queries and 56 exact application associations' {
  $script:F.Paths=@(1..27|ForEach-Object{"C:\FixtureOnly\app$_.exe"})
  $script:F.Noise=37;(Verified $script:F.Paths $package) -and $script:F.Calls -eq 2 -and $script:F.FilterCalls -eq 56
}
Check '28 unique pairs across two targets share profiles and exactly two store snapshots' {
  $script:F.Paths=@(1..27|ForEach-Object{"C:\FixtureOnly\app$_.exe"})
  $script:F.Noise=37;$ctx=@{}
  (Verified @($script:F.Paths[0..12]) $package $ctx) -and (Verified @($script:F.Paths[13..26]) '' $ctx) -and $script:F.Calls -eq 2 -and $script:F.ProfileCalls -eq 1 -and $script:F.FilterCalls -eq 56
}
Check 'store snapshot not reused on another invocation' {$ok=Verified @($path);$script:F.Rule.Enabled='False';$ok -and !(Verified @($path))}
Check 'duplicate store rule denied' {$script:F.Duplicate='ActiveStore';!(Verified @($path)) -and $script:storeCode -eq 25 -and $script:verifyReason -eq 'duplicate'}
Check 'missing persistent security filter denied' {$script:F.MissingSecurity='PersistentStore';!(Verified @($path)) -and $script:storeCode -eq 24 -and $script:verifyReason -eq 'filter_count'}
Check 'duplicate active security filter denied' {$script:F.DuplicateSecurity='ActiveStore';!(Verified @($path)) -and $script:storeCode -eq 25 -and $script:verifyReason -eq 'filter_count'}
Check 'last rule mismatch in ActiveStore denied' {$script:F.Paths=@($path,'C:\FixtureOnly\last.exe');$script:F.WrongActiveLast=$true;!(Verified $script:F.Paths) -and $script:storeCode -eq 25}
Check 'partial provider response denied' {$script:F.PartialFailure=$true;!(Verified @($path)) -and $script:storeCode -eq 29 -and $script:verifyReason -eq 'query_failed' -and $script:verifyStore -eq 'ActiveStore'}
Check 'wrong package SID denied' {$script:F.PackageFilter='S-1-15-2-98765';!(Verified @($path) $package)}
Check 'unexpected package-specific program restriction denied' {$script:F.PackageProgram=$path;!(Verified @($path) $package)}
Check 'package rule ID distinct from executable ID' {(Rule-Name ('package:'+$package)) -ne (Rule-Name $path)}
Check 'specific local user scope denied' {$script:F.Security.LocalUser='S-1-5-21-1234';!(Verified @($path))}
Check 'specific remote user scope denied' {$script:F.Security.RemoteUser='S-1-5-21-1234';!(Verified @($path))}
Check 'specific remote machine scope denied' {$script:F.Security.RemoteMachine='S-1-5-21-1234';!(Verified @($path))}
Check 'required authentication filter denied' {$script:F.Security.Authentication='Required';!(Verified @($path))}
Check 'required encryption filter denied' {$script:F.Security.Encryption='Required';!(Verified @($path))}
Check 'zero paths denied' { !(Verified @()) }
Check 'service disabled denied' {$script:F.ServiceStatus='Stopped';!(Verified @($path))}
Check 'profile disabled denied' {$script:F.ProfileEnabled='False';!(Verified @($path))}
Check 'profile merge disabled denied' {$script:F.PolicyMerge='False';!(Verified @($path))}
Check 'missing active rule denied' {$script:F.MissingStore='ActiveStore';!(Verified @($path))}
Check 'missing persistent rule denied' {$script:F.MissingStore='PersistentStore';!(Verified @($path)) -and $script:storeCode -eq 24 -and $script:verifyReason -eq 'missing'}
Check 'disabled rule denied' {$script:F.Rule.Enabled='False';!(Verified @($path))}
Check 'allow instead of block denied' {$script:F.Rule.Action='Allow';!(Verified @($path))}
Check 'inbound instead of outbound denied' {$script:F.Rule.Direction='Inbound';!(Verified @($path))}
Check 'partial profile denied' {$script:F.Rule.Profile='Private';!(Verified @($path))}
Check 'wrong rule group denied' {$script:F.Rule.Group='Other';!(Verified @($path))}
Check 'wrong program denied' {$script:F.Program='C:\FixtureOnly\other.exe';!(Verified @($path))}
Check 'unexpected package filter denied' {$script:F.Package='S-1-15-2-123';!(Verified @($path))}
Check 'missing IPv6 coverage denied' {$script:F.RemoteAddress=@($addresses[0],$addresses[1]);!(Verified @($path))}
Check 'unexpected narrow IPv4 denied' {$script:F.RemoteAddress=@('10.0.0.0/8','::/0');!(Verified @($path))}
Check 'loopback included denied' {$script:F.RemoteAddress=@('0.0.0.0/0','::/0');!(Verified @($path))}
Check 'IPv6 low half missing denied' {$script:F.RemoteAddress=@($addresses[0],$addresses[1],$addresses[3]);!(Verified @($path))}
Check 'IPv6 high half missing denied' {$script:F.RemoteAddress=@($addresses[0],$addresses[1],$addresses[2]);!(Verified @($path))}
Check 'expanded halves accepted' {$script:F.RemoteAddress=@($addresses[0],$addresses[1],'0:0:0:0:0:0:0:0/1','8000:0:0:0:0:0:0:0/1');Verified @($path)}
Check 'canonical IPv6 zero accepted' {$script:F.RemoteAddress=@($addresses[0],$addresses[1],'0:0:0:0:0:0:0:0/0');Verified @($path)}
Check 'local IP subset denied' {$script:F.LocalAddress=@('192.0.2.1');!(Verified @($path))}
Check 'TCP-only rule denied' {$script:F.Protocol='TCP';!(Verified @($path))}
Check 'remote port subset denied' {$script:F.RemotePort='443';!(Verified @($path))}
Check 'local port subset denied' {$script:F.LocalPort='123';!(Verified @($path))}
Check 'service-specific rule denied' {$script:F.Service='Fixture';!(Verified @($path))}
Check 'interface type subset denied' {$script:F.InterfaceType='Wireless';!(Verified @($path))}
Check 'interface alias subset denied' {$script:F.InterfaceAlias='Fixture';!(Verified @($path))}
Check 'rule name stable case insensitive' {(Rule-Name $path) -eq (Rule-Name $path.ToUpperInvariant())}
Check 'different path has different ID' {(Rule-Name $path) -ne (Rule-Name 'C:\FixtureOnly\other.exe')}
Check 'detect exact owned executable as running' {$script:F.Process=@([pscustomobject]@{ProcessName='app';Path=$path});Any-Running @($path)}
Check 'same basename unrelated executable not selected' {$script:F.Process=@([pscustomobject]@{ProcessName='app';Path='C:\FixtureOnly\other\app.exe'});!(Any-Running @($path))}
Check 'matching inaccessible path conservatively considered running' {$script:F.Process=@([pscustomobject]@{ProcessName='app';Path=$null});Any-Running @($path)}
$svcName='codex-windows-sandbox-service'
$svcPath="C:\FixtureOnly\$svcName.exe"
$svc=[pscustomobject]@{ProcessName=$svcName;SessionId=0;Path=$null}
Check 'Codex service with inaccessible path does not block transition' {$script:F.Process=@($svc);!(Any-Running @($svcPath))}
Check 'Codex service with visible path does not block elevated setup' {$script:F.Process=@([pscustomobject]@{ProcessName=$svcName;SessionId=0;Path=$svcPath});!(Any-Running @($svcPath))}
Check 'Codex service still counts before rule removal' {$script:F.Process=@($svc);Any-Running @($svcPath) $true}
Check 'interactive namesake still blocks' {$script:F.Process=@([pscustomobject]@{ProcessName=$svcName;SessionId=2;Path=$null});Any-Running @($svcPath)}
Check 'unknown session still blocks' {$script:F.Process=@([pscustomobject]@{ProcessName=$svcName;Path=$null});Any-Running @($svcPath)}
foreach($app in 'ChatGPT','Antigravity'){
  Check "service cannot hide running $app" {
    $appPath="C:\FixtureOnly\$app.exe"
    $script:F.Process=@($svc,[pscustomobject]@{ProcessName=$app;SessionId=2;Path=$appPath})
    Any-Running @($svcPath,$appPath)
  }
}
"$script:passed/$($script:passed+$script:failed) PASS, $script:failed failed. Synthetic mocked policy only; actual firewall not queried or changed."
exit [int]($script:failed -gt 0)

