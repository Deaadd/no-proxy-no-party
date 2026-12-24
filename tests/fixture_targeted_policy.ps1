# Windows PowerShell, synthetic CimInstance values only. No session is created and
# no real firewall/service/registry/network cmdlet is invoked by this fixture.
$ErrorActionPreference='Stop'
function Load-Source($path,$names){
  $tokens=$null;$errors=$null
  $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot ('..\crates\core\src\'+$path)),[ref]$tokens,[ref]$errors)
  if($errors.Count){throw 'Helper parse failed'}
  $defs=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names},$true))
  if($defs.Count -ne $names.Count){throw 'Unexpected helper source'}
  return ($defs.Extent.Text -join [Environment]::NewLine)
}
. ([scriptblock]::Create((Load-Source 'platform.ps1' @('Test-Rule','Policy-Digest','Policy-Signal','Discovery-Key','Rule-Name'))))
. ([scriptblock]::Create((Load-Source 'platform_targeted.ps1' @('Measure-RuleEvidence','Read-TargetRows','Test-TargetProfiles','Read-TargetLegacy','Read-TargetSnapshot'))))
$group='PM-fixture';$prefix='PM-fixture-';$addresses=@('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::/1','8000::/1')
$d=@{chat='C:\Fixtures\app1.exe';chatExe=@(1..21|ForEach-Object{"C:\Fixtures\app$_.exe"});anti=$null;antiExe=@();chrome=$null;chatVersion='1.0';package='S-1-15-2-42'}
$d.all=$d.chatExe
$classes=@('MSFT_NetApplicationFilter','MSFT_NetAddressFilter','MSFT_NetProtocolPortFilter','MSFT_NetServiceFilter','MSFT_NetInterfaceTypeFilter','MSFT_NetInterfaceFilter','MSFT_NetNetworkLayerSecurityFilter')
$fields=@('AppPath Package','LocalAddress RemoteAddress','Protocol LocalPort RemotePort','ServiceName','InterfaceType','InterfaceAlias','Authentication Encryption LocalUsers RemoteUsers RemoteMachines')
function New-TestObject($class,$id,$names){
  $x=[Microsoft.Management.Infrastructure.CimInstance]::new($class,'root/standardcimv2')
  foreach($n in @('InstanceID')+@($names.Split(' '))){
    $v=if($n -eq 'InstanceID'){$id}else{'Fixture'}
    $p=[Microsoft.Management.Infrastructure.CimProperty]::Create($n,[string]$v,[Microsoft.Management.Infrastructure.CimType]::String,[Microsoft.Management.Infrastructure.CimFlags]::None)
    $x.CimInstanceProperties.Add($p)
  }
  return $x
}
function Present($x,$h){foreach($n in $h.Keys){Add-Member -InputObject $x -Name $n -MemberType NoteProperty -Value $h[$n] -Force}}
$rules=@{};$filters=@{};$expectedPaths=@{}
foreach($s in 'PersistentStore','ActiveStore'){
  $rules[$s]=@{};$filters[$s]=@{}
  foreach($path in $d.all+@('package:'+$d.package)){
    $id=Rule-Name $path;$expectedPaths[$id]=$path
    $r=New-TestObject 'MSFT_NetFirewallRule' $id 'RuleGroup Enabled Direction Action Profiles'
    Present $r @{Name=$id;Group=$group;Enabled='True';Direction='Outbound';Action='Block';Profile='Any'}
    $rules[$s][$id]=$r
    $f=@();foreach($ix in 0..6){$f+=@(New-TestObject $classes[$ix] ($s+$id+$ix) $fields[$ix])}
    $f[0].CimInstanceProperties['AppPath'].Value=$path
    Present $f[0] @{Program=$(if($path.StartsWith('package:')){'Any'}else{$path});Package=$(if($path.StartsWith('package:')){$d.package}else{'Any'})}
    Present $f[1] @{LocalAddress='Any';RemoteAddress=$addresses}
    Present $f[2] @{Protocol='Any';LocalPort='Any';RemotePort='Any'}
    Present $f[3] @{Service='Any'};Present $f[4] @{InterfaceType='Any'};Present $f[5] @{InterfaceAlias='Any'}
    Present $f[6] @{LocalUser='Any';RemoteUser='Any';RemoteMachine='Any';Authentication='NotRequired';Encryption='NotRequired'}
    $filters[$s][$id]=$f
  }
}
function Read-FixtureFilter($r,$s,$ix){$script:fullCalls++;return $filters[$s][$r.Name][$ix]}
function Get-NetFirewallApplicationFilter{param([Parameter(ValueFromPipeline)]$r,$PolicyStore)process{Read-FixtureFilter $r $PolicyStore 0}}
function Get-NetFirewallAddressFilter{param([Parameter(ValueFromPipeline)]$r,$PolicyStore)process{Read-FixtureFilter $r $PolicyStore 1}}
function Get-NetFirewallPortFilter{param([Parameter(ValueFromPipeline)]$r,$PolicyStore)process{Read-FixtureFilter $r $PolicyStore 2}}
function Get-NetFirewallServiceFilter{param([Parameter(ValueFromPipeline)]$r,$PolicyStore)process{Read-FixtureFilter $r $PolicyStore 3}}
function Get-NetFirewallInterfaceTypeFilter{param([Parameter(ValueFromPipeline)]$r,$PolicyStore)process{Read-FixtureFilter $r $PolicyStore 4}}
function Get-NetFirewallInterfaceFilter{param([Parameter(ValueFromPipeline)]$r,$PolicyStore)process{Read-FixtureFilter $r $PolicyStore 5}}
function Get-NetFirewallSecurityFilter{param([Parameter(ValueFromPipeline)]$r,$PolicyStore)process{Read-FixtureFilter $r $PolicyStore 6}}
function Get-NetFirewallRule{
  [CmdletBinding()]param($Name,$PolicyStore,$DisplayGroup)
  if($DisplayGroup){if($DisplayGroup -ne 'ProxyGateway-KillSwitch'){throw 'unexpected group'};if($legacy){[pscustomobject]@{Name='legacy'}};return}
  if($Name -ne ($prefix+'*') -or $PolicyStore -notin 'ActiveStore','PersistentStore'){throw 'invalid selector'}
  foreach($r in $rules[$PolicyStore].Values){if($case -eq 'missing-id' -and $r.Name -eq $badId){continue};$r;if($case -eq 'double-id' -and $r.Name -eq $badId){$r}}
}
function Read-AssociatedFilters($session,$r,$s){
  if(!$session -or $s -notin 'ActiveStore','PersistentStore'){throw 'invalid MI association'}
  $script:targetCalls++;$f=$filters[$s][$r.Name]
  if($s -eq 'ActiveStore' -and $r.Name -eq $badId){
    if($case -eq 'cross-store'){$f=$filters.PersistentStore[$r.Name]}
    if($case -eq 'other-rule'){$f=$filters[$s][$alternate]}
    if($case -eq 'duplicate'){return @($f[0..5]) + @($f[5])}
    if($case -eq 'missing-class'){return $f[0..5]}
    if($case -eq 'extra-class'){return @($f)+@($f[0])}
    if($case -eq 'missing-field'){return @($f[0..5])+@(New-TestObject $classes[6] 'test' 'Authentication')}
    if($case -eq 'provider'){throw 'Unsupported association/store'}
  }
  return $f
}
function New-TargetSession {return [IO.MemoryStream]::new()}
function Get-Service {param($Name) [pscustomobject]@{Status=$(if($case -eq 'svc'){'Stopped'}else{'Running'})}}
function Get-NetFirewallProfile {param($PolicyStore) foreach($n in 'Domain','Private','Public'){[pscustomobject]@{Name=$n;Enabled='True';AllowLocalFirewallRules=$(if($case -eq 'merge'){'False'}else{'NotConfigured'});DisabledInterfaceAliases=$(if($case -eq 'excluded'){'tun0'}else{$null})}}}
function Policy-Legacy {return @($false)}
function Policy-Stamp {$script:captures++;$script:policyGuard=('a'*64);if($case -eq 'race' -and $script:captures -gt 1){return ('3'*64)};return ('2'*64)}
function Discover {$after=$d.Clone();if($case -eq 'app-change'){$after.chatVersion='2.0'};return $after}
$collectEvidence=$true;$script:fullCalls=0;$script:targetCalls=0;$base=@();$badId=Rule-Name $d.all[0];$alternate=Rule-Name $d.all[1]
foreach($s in 'PersistentStore','ActiveStore'){foreach($r in $rules[$s].Values){
  $p=$expectedPaths[$r.Name];$isPkg=$p.StartsWith('package:');$pkg=if($isPkg){$d.package}else{''}
  $script:rowEvidence=$null
  if(!(Test-Rule $r $p $pkg $s $group $addresses) -or $script:rowEvidence -cnotmatch '^[a-f0-9]{64}$'){throw 'Strict baseline unavailable'}
  $base+=@($script:rowEvidence)
}}
if($fullCalls -ne 308){throw "Wrong strict query count: $fullCalls"}
[Array]::Sort($base,[StringComparer]::Ordinal);$key=Policy-Digest @('pm-owned-guard-v1',('a'*64),(Policy-Digest $base))
function Observe {$script:captures=0;try{return Read-TargetSnapshot $d}catch{return $null}}
$case='';$legacy=$false;$match=Observe
if(!$match -or $match.targetedKey -cne $key -or $match.policyStamp -ne ('2'*64) -or $targetCalls -ne 44){throw "Target vs strict mismatch; MI calls=$targetCalls"}
foreach($case in 'cross-store','other-rule','duplicate','missing-class','extra-class','missing-field','provider','missing-id','double-id','svc','merge','excluded','race','app-change'){
  $r=Observe;if($r -and $r.targetedKey -ceq $key){throw "Unexpected exact match: $case"}
}
$case='';$legacy=$true;if(!(Observe).legacy){throw 'Legacy presence lost'}
$legacy=$false
foreach($ix in 0..6){
  $f=$filters.ActiveStore[$badId][$ix];$prop=$f.CimInstanceProperties[$fields[$ix].Split(' ')[0]];$v=$prop.Value;$prop.Value='changed'
  if((Observe).targetedKey -ceq $key){throw "Unnoticed filter mutation: $ix"};$prop.Value=$v
}
'PASS: strict 22 x 2 x 7 = 308 associated filter queries vs targeted 22 x 2 = 44; unchanged rows agree, all 7 mutations detected, role/class/field/store/ID/provider/profile/race failures and legacy. Synthetic only.'
