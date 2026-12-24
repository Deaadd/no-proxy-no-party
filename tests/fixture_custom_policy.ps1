# Windows PowerShell 5.1. Only extracted definitions + in-memory fake stores.
# The production entry point is not executed. No real firewall, process, task,
# service, network or registry cmdlet may execute in this fixture.
$ErrorActionPreference='Stop'
function Load-Functions($file,$names){
  $t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot ('..\crates\core\src\'+$file)),[ref]$t,[ref]$e)
  if($e.Count){throw ('Parse failed: '+$file+' '+$e[0].Message)}
  $defs=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names},$true))
  if($defs.Count -ne $names.Count){throw 'Unexpected function list'}
  $allowed=$names+@('Custom-Has-Keys','Custom-Path','Open-Custom-Lock','Custom-Running','Custom-Rule-OK','Custom-Rule-Name','Custom-Expected','Custom-Query','Custom-ReadStores','Custom-Verify','Custom-Gateway-Running','Profiles-OK','Policy-Stamp','Test-Pairs','Close-Verification','Test-Rule','Get-NetFirewallRule','New-NetFirewallRule','Remove-NetFirewallRule','Get-NetFirewallApplicationFilter','Get-NetFirewallAddressFilter','Get-NetFirewallPortFilter','Get-NetFirewallServiceFilter','Get-NetFirewallInterfaceTypeFilter','Get-NetFirewallInterfaceFilter','Get-NetFirewallSecurityFilter','Get-NetTCPConnection','Get-Process','Compare-Object','Sort-Object','ForEach-Object','Out-Null','ConvertFrom-Json','Join-Path','Get-Item','Measure-RuleEvidence','Add-Type')
  foreach($d in $defs){foreach($c in $d.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)){if($c.GetCommandName() -notin $allowed -or $c.InvocationOperator -ne [Management.Automation.Language.TokenKind]::Unknown){throw ('Unexpected fixture action '+$c.GetCommandName())}}}
  return ($defs.Extent.Text -join [Environment]::NewLine)
}
. ([scriptblock]::Create((Load-Functions 'platform_custom_common.ps1' @('Custom-Has-Keys','Read-Custom-Input','Custom-Running'))))
. ([scriptblock]::Create((Load-Functions 'platform_custom_policy.ps1' @('Custom-Rule-Name','Custom-Expected','Custom-Query','Custom-ReadStores','Custom-Rule-OK','Custom-Verify','Custom-VerifyBatch','Custom-Gateway-Running','Custom-Setup','Custom-Remove'))))
. ([scriptblock]::Create((Load-Functions 'platform.ps1' @('Test-Rule'))))
$group='ProxyManager-Custom-v1-8c3eca73';$prefix=$group+'-'
$addresses=@('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::/1','8000::/1')
$script:collectEvidence=$false
$first=[pscustomobject]@{id='custom-'+('1'*32);mainPath='C:\Fixtures\editor[2].exe';helperPaths=@('C:\Fixtures\worker.exe');identityDigest='a'*64;files=@()}
$second=[pscustomobject]@{id='custom-'+('2'*32);mainPath='C:\Fixtures\other.exe';helperPaths=@();identityDigest='b'*64;files=@()}
$Mode='verify'
function Reset-Fixture{
  $script:F=@{PersistentStore=@{};ActiveStore=@{};read=0;created=0;removed=0;filters=0;running=$false;gateway=$false;profiles=$true;stamp=0;race=$false;queryError='';failAt=0;afterCreateFail=$false;removeFail=$false}
  foreach($s in 'PersistentStore','ActiveStore'){$script:F[$s]['builtin-fixture']=[pscustomobject]@{Name='builtin-fixture';Group='Builtin';Program='C:\Fixture\unrelated.exe'}}
}
function Custom-Path($path,$existing){if($path -notlike 'C:\Fixtures\*.exe'){throw 'unexpected fixture path'}}
function Open-Custom-Lock {throw 'fixture refused native file lookup'}
function Get-Process {[CmdletBinding()]param() if($script:F.running){[pscustomobject]@{ProcessName='editor[2]'}}}
function Get-NetTCPConnection {[CmdletBinding()]param($LocalPort,$State)if($LocalPort -ne 18819 -or $State -ne 'Listen'){throw 'unexpected listener query'};if($script:F.gateway){[pscustomobject]@{State='Listen'}}else{Write-Error -Category ObjectNotFound -Message 'No synthetic listener' -ErrorAction Stop}}
function Profiles-OK {return $script:F.profiles}
function Policy-Stamp {$script:F.stamp++;if($script:F.race -and $script:F.stamp%2 -eq 0){return 'b'*64};return 'a'*64}
function Close-Verification($context){}
function Test-Pairs($items,$context){
  foreach($q in $items){foreach($store in 'PersistentStore','ActiveStore'){
    try{if(!(Test-Rule $q[$store] $q.path $q.pkg $store $group $addresses)){$script:storeCode=if($store -eq 'PersistentStore'){24}else{25};return $false}}
    catch{$script:storeCode=29;return $false}
  }};return $true
}
function Get-NetFirewallRule{
  [CmdletBinding()]param([string]$Name,[string]$PolicyStore)
  if(!$Name.StartsWith($prefix) -or $PolicyStore -notin 'PersistentStore','ActiveStore'){throw 'unscoped fixture read'}
  $script:F.read++
  if($script:F.queryError -eq $PolicyStore){throw 'synthetic read error'}
  foreach($r in $script:F[$PolicyStore].Values){if($r.Name -like $Name){$r}}
}
function New-NetFirewallRule{
  [CmdletBinding()]param($Name,$DisplayName,$Group,$Direction,$Action,$Enabled,$Profile,$Program,$Protocol,$RemoteAddress,$PolicyStore)
  if($Name -cnotmatch ('^'+[regex]::Escape($prefix)+'custom-[0-9a-f]{32}-[0-9a-f]{64}$') -or $Group -cne $group -or $PolicyStore -ne 'PersistentStore' -or $Direction -ne 'Outbound' -or $Action -ne 'Block' -or $Enabled -ne 'True' -or $Profile -ne 'Any' -or $Protocol -ne 'Any' -or @($RemoteAddress).Count -ne 4){throw 'unscoped fixture creation'}
  $script:F.created++
  if($script:F.failAt -eq $script:F.created -and !$script:F.afterCreateFail){throw 'synthetic creation failure'}
  $v=@{Name=$Name;Group=$Group;Direction=$Direction;Action=$Action;Enabled=$Enabled;Profile=$Profile;Program=$Program;Protocol=$Protocol;RemoteAddress=$RemoteAddress}
  foreach($s in 'PersistentStore','ActiveStore'){$script:F[$s][$Name]=[pscustomobject]$v.Clone()}
  if($script:F.failAt -eq $script:F.created -and $script:F.afterCreateFail){throw 'synthetic uncertain mutation'}
}
function Remove-NetFirewallRule{
  [CmdletBinding()]param($Name,$PolicyStore)
  if($Name -cnotmatch ('^'+[regex]::Escape($prefix)+'custom-[0-9a-f]{32}-[0-9a-f]{64}$') -or $PolicyStore -ne 'PersistentStore' -or !$script:F.PersistentStore.ContainsKey($Name)){throw 'unscoped fixture removal'}
  if($script:F.removeFail){throw 'synthetic removal failure'}
  $script:F.removed++
  $script:F.PersistentStore.Remove($Name);$script:F.ActiveStore.Remove($Name)
}
function Get-NetFirewallApplicationFilter{param([Parameter(ValueFromPipeline)]$x,$PolicyStore)process{$script:F.filters++;[pscustomobject]@{Program=$x.Program;Package='Any'}}}
function Get-NetFirewallAddressFilter{param([Parameter(ValueFromPipeline)]$x,$PolicyStore)process{[pscustomobject]@{LocalAddress='Any';RemoteAddress=$x.RemoteAddress}}}
function Get-NetFirewallPortFilter{param([Parameter(ValueFromPipeline)]$x,$PolicyStore)process{[pscustomobject]@{Protocol=$x.Protocol;LocalPort='Any';RemotePort='Any'}}}
function Get-NetFirewallServiceFilter{param([Parameter(ValueFromPipeline)]$x,$PolicyStore)process{[pscustomobject]@{Service='Any'}}}
function Get-NetFirewallInterfaceTypeFilter{param([Parameter(ValueFromPipeline)]$x,$PolicyStore)process{[pscustomobject]@{InterfaceType='Any'}}}
function Get-NetFirewallInterfaceFilter{param([Parameter(ValueFromPipeline)]$x,$PolicyStore)process{[pscustomobject]@{InterfaceAlias='Any'}}}
function Get-NetFirewallSecurityFilter{param([Parameter(ValueFromPipeline)]$x,$PolicyStore)process{[pscustomobject]@{LocalUser='Any';RemoteUser='Any';RemoteMachine='Any';Authentication='NotRequired';Encryption='NotRequired'}}}
function Count-Custom($s){return @($script:F[$s].Values|Where-Object{$_.Name.StartsWith($prefix)}).Count}
function Require([bool]$ok,$why){if(!$ok){throw $why}}
Reset-Fixture
Require ((Custom-Setup $first) -eq 0) 'setup first'
Require ((Custom-Setup $second) -eq 0) 'setup second'
Require ((Count-Custom 'PersistentStore') -eq 3 -and (Count-Custom 'ActiveStore') -eq 3) 'each path in both stores'
$F.read=0;$F.filters=0;$batch=Custom-VerifyBatch @($first,$second)
Require ($batch.entries.Count -eq 2 -and @($batch.entries|Where-Object code -ne 0).Count -eq 0 -and $F.read -eq 2 -and $F.filters -eq 6) 'one snapshot per store and all exact pairs'
$name=Custom-Rule-Name $first.id $first.mainPath
$F.ActiveStore[$name].Program='C:\Fixtures\unexpected.exe';$batch=Custom-VerifyBatch @($first,$second)
Require ($batch.entries[0].code -eq 25) 'active-only mismatch'
$F.ActiveStore[$name].Program=$first.mainPath
$F.race=$true;Require (@((Custom-VerifyBatch @($first,$second)).entries|Where-Object code -ne 29).Count -eq 0) 'unstable policy denied';$F.race=$false
$F.queryError='ActiveStore';Require (@((Custom-VerifyBatch @($first,$second)).entries|Where-Object code -ne 29).Count -eq 0) 'unknown store denied';$F.queryError=''
$F.running=$true;Require ((Custom-Remove $first) -eq 10 -and $F.removed -eq 0) 'running namesake refused';$F.running=$false
Require ((Custom-Remove $first) -eq 0 -and (Count-Custom 'PersistentStore') -eq 1 -and (Count-Custom 'ActiveStore') -eq 1) 'exact scoped removal'
Require ($F.PersistentStore.ContainsKey('builtin-fixture') -and $F.ActiveStore.ContainsKey('builtin-fixture')) 'builtin untouched'
Reset-Fixture;$F.failAt=2
Require ((Custom-Setup $first) -eq 22 -and (Count-Custom 'PersistentStore') -eq 0 -and $F.removed -eq 1) 'confirmed creation rollback only'
Reset-Fixture;$F.failAt=1;$F.afterCreateFail=$true
Require ((Custom-Setup $first) -eq 122 -and (Count-Custom 'PersistentStore') -eq 1 -and $F.removed -eq 0) 'ambiguous created rule retained'
Reset-Fixture;Require ((Custom-Setup $first) -eq 0) 'setup for conflict'
$F.PersistentStore[$name].Group='Foreign';Require ((Custom-Setup $first) -eq 21 -and $F.removed -eq 0 -and $F.created -eq 2) 'foreign rule not overwritten'
Require ((Custom-Remove $first) -eq 24 -and $F.removed -eq 0) 'foreign rule not removed'
Reset-Fixture;Require ((Custom-Setup $first) -eq 0) 'setup for active-only conflict'
$F.PersistentStore.Remove($name);Require ((Custom-Setup $first) -eq 21) 'active-only override not adopted'
Require ((Custom-Remove $first) -eq 25 -and $F.removed -eq 0) 'active-only override not removed'
Reset-Fixture;$F.gateway=$true;Require ((Custom-Setup $first) -eq 10 -and $F.created -eq 0) 'live gateway refused'
$Mode='running';$script:PM_CUSTOM_DATA_B64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{schema=1;specs=@($first)}|ConvertTo-Json -Compress -Depth 6)))
$received=Read-Custom-Input $true
Require ($received.specs[0].id -ceq $first.id) 'bounded data-only payload'
'PASS: exact scoped rules, both stores, batch, mismatch/unknown/race, process/gateway, ownership conflict, rollback, ambiguous mutation, explicit removal. All calls synthetic.'
