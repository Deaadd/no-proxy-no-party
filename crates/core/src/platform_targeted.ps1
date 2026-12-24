# Production support for non-elevated inspection only. No raw fields leave this process.
function Measure-RuleEvidence($store,$rule,$filters){
  try{
    if($store -cnotin 'PersistentStore','ActiveStore' -or @($filters).Count -ne 7){return $null}
    $required=@{
      MSFT_NetFirewallRule='InstanceID RuleGroup Enabled Direction Action Profiles'
      MSFT_NetApplicationFilter='InstanceID AppPath Package'
      MSFT_NetAddressFilter='InstanceID LocalAddress RemoteAddress'
      MSFT_NetProtocolPortFilter='InstanceID Protocol LocalPort RemotePort'
      MSFT_NetServiceFilter='InstanceID ServiceName'
      MSFT_NetInterfaceTypeFilter='InstanceID InterfaceType'
      MSFT_NetInterfaceFilter='InstanceID InterfaceAlias'
      MSFT_NetNetworkLayerSecurityFilter='InstanceID Authentication Encryption LocalUsers RemoteUsers RemoteMachines'
    }
    $byClass=@{}
    foreach($obj in @($rule)+@($filters)){
      $sys=$obj.CimSystemProperties
      $class=[string]$sys.ClassName
      if(!$required.ContainsKey($class) -or $byClass.ContainsKey($class) -or ([string]$sys.Namespace).Replace('\','/') -ine 'root/standardcimv2'){return $null}
      $byClass[$class]=$obj
    }
    if($rule.CimSystemProperties.ClassName -cne 'MSFT_NetFirewallRule'){return $null}
    $parts=[Collections.Generic.List[object]]::new()
    $parts.Add('pm-owned-cim-v1');$parts.Add($store)
    $classes=[string[]]@($required.Keys);[Array]::Sort($classes,[StringComparer]::Ordinal)
    foreach($class in $classes){
      $props=$byClass[$class].CimInstanceProperties
      if(!$props -or $props.Count -gt 256){return $null}
      foreach($name in $required[$class].Split(' ')){if($null -eq $props[$name]){return $null}}
      if(![string]$props['InstanceID'].Value){return $null}
      $parts.Add($class)
      $names=[string[]]@($props|ForEach-Object{$_.Name});[Array]::Sort($names,[StringComparer]::Ordinal)
      foreach($name in $names){
        $p=$props[$name];$v=$p.Value
        if($p.CimType.ToString() -notmatch '^(Boolean|SInt(8|16|32|64)|UInt(8|16|32|64)|String|DateTime|Real(32|64)|Char16)(Array)?$'){return $null}
        $parts.Add($name);$parts.Add($p.CimType.ToString());$parts.Add($v)
      }
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject ($parts.ToArray()) -Depth 6 -Compress))
    $h=[Security.Cryptography.SHA256]::Create()
    try{return [BitConverter]::ToString($h.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}
  }catch{return $null}
}
# PM_CAPTURE_END
function Read-AssociatedFilters($session,$rule,$store){
  # NetSecurity's installed CDXML uses GroupComponent -> PartComponent and the
  # PolicyStore query option on each of the seven associations. MustComply is
  # mandatory; unsupported store/options/association forms must raise or miss.
  $o=[Microsoft.Management.Infrastructure.Options.CimOperationOptions]::new()
  try{
    $o.Timeout=[TimeSpan]::FromSeconds(5)
    $o.SetCustomOption('PolicyStore',[string]$store,$true)
    $nullString=[Management.Automation.Language.NullString]::Value
    foreach($row in $session.EnumerateAssociatedInstances('root/standardcimv2',$rule,$nullString,$nullString,'GroupComponent','PartComponent',$o)){$row}
  }finally{$o.Dispose()}
}
function Test-TargetProfiles{
  foreach($n in 'BFE','MpsSvc'){if((Get-Service -Name $n -ErrorAction Stop).Status -ne 'Running'){return $false}}
  $seen=@{}
  foreach($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)){
    $name=[string]$p.Name
    if($name -notin 'Domain','Private','Public' -or $seen.ContainsKey($name)){return $false}
    if([string]$p.Enabled -ne 'True' -or [string]$p.AllowLocalFirewallRules -notin 'True','NotConfigured' -or !$p.PSObject.Properties['DisabledInterfaceAliases']){return $false}
    foreach($alias in $p.DisabledInterfaceAliases){if($alias -and $alias -ne 'NotConfigured'){return $false}}
    $seen[$name]=$true
  }
  return $seen.Count -eq 3
}
function Read-TargetLegacy {
  foreach($s in 'PersistentStore','ActiveStore'){
    try{if(@(Get-NetFirewallRule -DisplayGroup 'ProxyGateway-KillSwitch' -PolicyStore $s -ErrorAction Stop).Count){return $true}}
    catch{if($_.CategoryInfo.Category -ne 'ObjectNotFound'){throw}}
  }
  $state=@(Policy-Legacy)
  if(!$state.Count -or $state[0] -isnot [bool]){throw 'Legacy status unavailable'}
  if($state[0]){return $true}
  foreach($t in $state|Select-Object -Skip 1){if($t -match ':True$'){return $true}}
  return $false
}
function Read-TargetRows($session,$d){
  $map=@{}
  foreach($p in $d.all){$id=Rule-Name $p;if($map.ContainsKey($id)){throw 'Ambiguous path'};$map[$id]=$true}
  if($d.package){$id=Rule-Name ('package:'+$d.package);if($map.ContainsKey($id)){throw 'Ambiguous package'};$map[$id]=$true}
  if(!$map.Count -or $map.Count -gt 128){throw 'Unsupported inventory'}
  $rows=[Collections.Generic.List[string]]::new()
  foreach($s in 'PersistentStore','ActiveStore'){
    $found=@{}
    foreach($r in @(Get-NetFirewallRule -Name ($prefix+'*') -PolicyStore $s -ErrorAction Stop)){
      $id=[string]$r.Name
      if(!$map.ContainsKey($id)){continue}
      if($found.ContainsKey($id)){throw 'Ambiguous association'}
      $found[$id]=$true
      $f=@(Read-AssociatedFilters $session $r $s)
      $key=Measure-RuleEvidence $s $r $f
      if($key -cnotmatch '^[a-f0-9]{64}$'){throw 'Insufficient evidence'}
      $rows.Add($key)
    }
    if($found.Count -ne $map.Count){throw 'Missing rule'}
  }
  $sorted=$rows.ToArray();[Array]::Sort($sorted,[StringComparer]::Ordinal)
  return (Policy-Digest $sorted)
}
function New-TargetSession {return [Microsoft.Management.Infrastructure.CimSession]::Create([Management.Automation.Language.NullString]::Value)}
function Read-TargetSnapshot($d){
  $before=Policy-Stamp;$g=$script:policyGuard
  if(!$before -or !$g -or !(Test-TargetProfiles)){return $null}
  $legacy=Read-TargetLegacy
  $session=New-TargetSession
  try{$rows=Read-TargetRows $session $d}finally{$session.Dispose()}
  $after=Discover;$stamp=Policy-Stamp
  $signal=Policy-Signal $d $before
  if(!$signal -or $stamp -cne $before -or $g -cne $script:policyGuard -or $signal -cne (Policy-Signal $after $stamp) -or $legacy -ne (Read-TargetLegacy) -or !(Test-TargetProfiles)){return $null}
  return @{policyStamp=$stamp;policySignal=$signal;targetedKey=(Policy-Digest @('pm-owned-guard-v1',$g,$rows));legacy=$legacy;chatIdentity=(Discovery-Key $d 'chatgpt');antiIdentity=(Discovery-Key $d 'antigravity');chromeIdentity=(Discovery-Key $d 'chrome')}
}
