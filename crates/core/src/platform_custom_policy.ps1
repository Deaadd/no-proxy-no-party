# Only included in the explicit protected-app policy helper, never proxy-only launch.
function Custom-Rule-Name([string]$id,[string]$path){
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$h=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($path.ToLowerInvariant()))).Replace('-','').ToLowerInvariant();return ($prefix+$id+'-'+$h)}
  finally{$sha.Dispose()}
}
function Custom-Expected($spec){
  $want=@{}
  foreach($p in @($spec.mainPath)+@($spec.helperPaths)){
    $name=Custom-Rule-Name $spec.id $p
    if($want.ContainsKey($name)){throw 'Rule identity collision'}
    $want[$name]=$p
  }
  return $want
}
function Custom-Query([string]$selector,[string]$store){
  if($store -cnotin 'PersistentStore','ActiveStore' -or !$selector.StartsWith($prefix,[StringComparison]::Ordinal)){throw 'Invalid custom store query'}
  try{return @(Get-NetFirewallRule -Name $selector -PolicyStore $store -ErrorAction Stop)}
  catch{if($_.CategoryInfo.Category -eq 'ObjectNotFound'){return @()};throw}
}
function Custom-ReadStores([string]$selector){
  $result=@{}
  foreach($store in 'PersistentStore','ActiveStore'){
    $result[$store]=@(Custom-Query $selector $store)
  }
  return $result
}
function Custom-Rule-OK($r,[string]$id,[string]$path,[string]$store){
  if($null -eq $r -or $r.Name -cne $id){return $false}
  return (Test-Rule $r $path '' $store $group $addresses)
}
function Custom-Verify($spec,$snapshot,[bool]$allowMissing=$false,$context=$null){
  $want=Custom-Expected $spec
  $pairs=@{}
  if($context){foreach($id in $want.Keys){$pairs[$id]=@{path=$want[$id];pkg=''}}}
  foreach($store in 'PersistentStore','ActiveStore'){
    $code=if($store -eq 'PersistentStore'){24}else{25}
    $seen=@{}
    foreach($r in $snapshot[$store]){
      $id=[string]$r.Name
      if(!$id.StartsWith(($prefix+$spec.id+'-'),[StringComparison]::Ordinal)){continue}
      if(!$want.ContainsKey($id) -or $seen.ContainsKey($id)){return $code}
      $seen[$id]=$true
      if($context){$pairs[$id][$store]=$r}
      else{
        try{if(!(Custom-Rule-OK $r $id $want[$id] $store)){return $code}}
        catch{if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match '0x80070005'){return 26};return 29}
      }
    }
    if(!$allowMissing -and $seen.Count -ne $want.Count){return $code}
  }
  if($context -and !(Test-Pairs @($pairs.Values) $context)){return $script:storeCode}
  return 0
}
function Custom-VerifyBatch($specs){
  $entries=@()
  $status=0;$context=@{clock=[Diagnostics.Stopwatch]::StartNew()}
  try{
    if(!(Profiles-OK)){$status=14}
    else{
      $before=Policy-Stamp
      if(!$before){$status=29}
      else{
        $snapshot=Custom-ReadStores ($prefix+'*')
        foreach($spec in $specs){
          $code=Custom-Verify $spec $snapshot $false $context
          $entries+=@([pscustomobject]@{id=$spec.id;code=$code})
        }
        $after=Policy-Stamp
        if(!$after -or $after -cne $before -or !(Profiles-OK)){$status=29}
      }
    }
  }catch{if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match '0x80070005'){$status=26}else{$status=29}}
  finally{Close-Verification $context}
  if($status){$entries=@($specs|ForEach-Object{[pscustomobject]@{id=$_.id;code=$status}})}
  return @{entries=@($entries)}
}
function Custom-Gateway-Running {
  try{return @(Get-NetTCPConnection -LocalPort 18819 -State Listen -ErrorAction Stop).Count -gt 0}
  catch{if($_.CategoryInfo.Category -eq 'ObjectNotFound'){return $false};throw}
}
function Custom-Setup($spec){
  if(Custom-Running $spec){return 10}
  if(Custom-Gateway-Running){return 10}
  if(!(Profiles-OK)){return 14}
  $want=Custom-Expected $spec
  $created=[Collections.Generic.List[string]]::new()
  $failure=21;$attemptedNew=$null
  try{
    $before=Custom-ReadStores ($prefix+$spec.id+'-*')
    $code=Custom-Verify $spec $before $true
    if($code){if($code -in 26,28,29){return $code};return 21}
    $localNames=@($before.PersistentStore|ForEach-Object{$_.Name})
    foreach($r in $before.ActiveStore){if($localNames -cnotcontains [string]$r.Name){return 21}}
    # Never overwrite an unexpected local rule, and never write ActiveStore.
    foreach($id in $want.Keys){
      $path=$want[$id]
      $failure=21
      if(Custom-Running $spec){throw 'Target started'}
      $old=@(Custom-Query $id 'PersistentStore')
      if($old.Count){
        if($old.Count -ne 1 -or !(Custom-Rule-OK $old[0] $id $path 'PersistentStore')){throw 'Own rule conflict'}
        continue
      }
      $failure=22;$attemptedNew=$id
      New-NetFirewallRule -Name $id -DisplayName ('Proxy Manager (custom): '+[IO.Path]::GetFileName($path)) -Group $group -Direction Outbound -Action Block -Enabled True -Profile Any -Program $path -Protocol Any -RemoteAddress $addresses -PolicyStore PersistentStore -ErrorAction Stop|Out-Null
      $created.Add([string]$id);$attemptedNew=$null
    }
    $failure=29
    if(!(Profiles-OK)){throw 'Profile changed'}
    $after=Custom-ReadStores ($prefix+$spec.id+'-*')
    $failure=Custom-Verify $spec $after
    if($failure){throw 'Policy not active'}
    return 0
  }catch{
    if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match '0x80070005'){$failure=26}
    if($failure -eq 0){$failure=29}
    # Undo only rules created during this invocation, only after exclusive
    # matching ownership and stopped-process checks. Unknown means retain them.
    $mayRemain=$false
    if($attemptedNew){
      # A provider may create a rule and then report failure. It is not in the
      # confirmed-created set, so never remove it speculatively.
      try{if(@(Custom-Query $attemptedNew 'PersistentStore').Count){$mayRemain=$true}}catch{$mayRemain=$true}
    }
    if($created.Count){
      try{
        if((Custom-Running $spec) -or (Custom-Gateway-Running)){throw 'Rollback while active'}
        foreach($id in $created){
          $r=@(Custom-Query $id 'PersistentStore')
          if($r.Count -ne 1 -or !(Custom-Rule-OK $r[0] $id $want[$id] 'PersistentStore')){throw 'Rollback ownership unknown'}
        }
        foreach($id in $created){
          if(Custom-Running $spec){throw 'Rollback while running'}
          Remove-NetFirewallRule -Name $id -PolicyStore PersistentStore -ErrorAction Stop
        }
        foreach($id in $created){foreach($store in 'PersistentStore','ActiveStore'){if(@(Custom-Query $id $store).Count){throw 'Rollback incomplete'}}}
      }catch{$mayRemain=$true}
    }
    if($mayRemain){$failure+=100}
    return $failure
  }
}
function Custom-Remove($spec){
  if(Custom-Running $spec){return 10}
  if(Custom-Gateway-Running){return 10}
  $want=Custom-Expected $spec
  $selector=$prefix+$spec.id+'-*'
  try{
    $snapshot=Custom-ReadStores $selector
    $code=Custom-Verify $spec $snapshot $true
    if($code){return $code}
    $remove=@()
    foreach($r in $snapshot.PersistentStore){
      if($want.ContainsKey([string]$r.Name)){$remove+=@([string]$r.Name)}
    }
    # An effective rule without a matching persistent rule is not ours to delete.
    foreach($r in $snapshot.ActiveStore){if($remove -cnotcontains [string]$r.Name){return 25}}
    if(Custom-Running $spec){return 10}
    foreach($id in $remove){
      if(Custom-Running $spec){return 124}
      $r=@(Custom-Query $id 'PersistentStore')
      if($r.Count -ne 1 -or !(Custom-Rule-OK $r[0] $id $want[$id] 'PersistentStore')){return 124}
      Remove-NetFirewallRule -Name $id -PolicyStore PersistentStore -ErrorAction Stop
    }
    $after=Custom-ReadStores $selector
    if($after.PersistentStore.Count -or $after.ActiveStore.Count){return 125}
    return 0
  }catch{if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match '0x80070005'){return 126};return 129}
}
