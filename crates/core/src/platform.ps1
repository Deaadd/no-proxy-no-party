$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$group='ProxyManager-v1-8c3eca73'
$prefix='ProxyManager-v1-8c3eca73-'
$addresses=@('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::/1','8000::/1')
$port=18819
function Write-Result($obj){$obj|ConvertTo-Json -Compress -Depth 6;exit 0}
function List-Exe([string]$root){
  if(!(Test-Path -LiteralPath $root -PathType Container)){return @()}
  $r=Get-Item -LiteralPath $root
  if($r.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked root'}
  $base=$r.FullName.TrimEnd('\')+'\'
  $stack=[Collections.Generic.Stack[string]]::new();$stack.Push($r.FullName)
  $dirs=0;$exes=0
  while($stack.Count){
    $dirs++;if($dirs -gt 20000){throw 'Inventory too large'}
    foreach($item in Get-ChildItem -LiteralPath $stack.Pop() -Force){
      if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){continue}
      if(!$item.FullName.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid root'}
      if($item.PSIsContainer){$stack.Push($item.FullName)}
      elseif($item.Extension -ieq '.exe'){$exes++;if($exes -gt 1024){throw 'Inventory too large'};$item.FullName}
    }
  }
}
function Package-Sid([string]$pfn){
  if($pfn -ne 'OpenAI.Codex_2p2nqsd0c76g0'){throw 'Unrecognised package'}
  if(!('PmNativeSid' -as [type])){Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class PmNativeSid{[DllImport("userenv.dll",CharSet=CharSet.Unicode)]public static extern int DeriveAppContainerSidFromAppContainerName(string name,out IntPtr sid);[DllImport("advapi32.dll")]public static extern IntPtr FreeSid(IntPtr sid);}'}
  $ptr=[IntPtr]::Zero
  if([PmNativeSid]::DeriveAppContainerSidFromAppContainerName($pfn,[ref]$ptr) -ne 0 -or $ptr -eq [IntPtr]::Zero){throw 'Package SID unavailable'}
  try{[Security.Principal.SecurityIdentifier]::new($ptr).Value}finally{[void][PmNativeSid]::FreeSid($ptr)}
}
function Version-Text([string]$v){
  if($v -match '^\d+(\.\d+){1,5}([-+][A-Za-z0-9._-]{1,20})?$'){return $v}
  return $null
}
function Discover {
  $chat=$null;$anti=$null;$chrome=$null;$chatExe=@();$antiExe=@();$pkgSid=$null;$chatVersion=$null;$antiVersion=$null;$chromeVersion=$null
  $pkg=Get-AppxPackage -Name 'OpenAI.Codex' -ErrorAction SilentlyContinue|Where-Object{$_.PackageFamilyName -eq 'OpenAI.Codex_2p2nqsd0c76g0' -and $_.Status -eq 'Ok' -and $_.SignatureKind -eq 'Store'}|Select-Object -First 1
  if($pkg){
    $path=Join-Path $pkg.InstallLocation 'app\ChatGPT.exe'
    if(Test-Path -LiteralPath $path -PathType Leaf){$chat=$path;$chatExe=@(List-Exe $pkg.InstallLocation);$pkgSid=Package-Sid $pkg.PackageFamilyName;$chatVersion=Version-Text ([string]$pkg.Version)}
  }
  $antiRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Antigravity'
  $path=Join-Path $antiRoot 'Antigravity.exe'
  if(Test-Path -LiteralPath $path -PathType Leaf){
    $sig=Get-AuthenticodeSignature -LiteralPath $path
    if($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match '(^|,\s*)O=Google LLC(,|$)'){$anti=$path;$antiExe=@(List-Exe $antiRoot);$antiVersion=Version-Text ([string](Get-Item -LiteralPath $path).VersionInfo.ProductVersion)}
  }
  foreach($base in @([Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86'),[Environment]::GetFolderPath('LocalApplicationData'))){
    if(!$base){continue}
    $path=Join-Path $base 'Google\Chrome\Application\chrome.exe'
    if(Test-Path -LiteralPath $path -PathType Leaf){
      $sig=Get-AuthenticodeSignature -LiteralPath $path
      if($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match '(^|,\s*)O=Google LLC(,|$)'){$chrome=$path;$chromeVersion=Version-Text ([string](Get-Item -LiteralPath $path).VersionInfo.ProductVersion);break}
    }
  }
  @{chat=$chat;anti=$anti;chrome=$chrome;chatVersion=$chatVersion;antiVersion=$antiVersion;chromeVersion=$chromeVersion;package=$pkgSid;chatExe=@($chatExe);antiExe=@($antiExe);all=@($chatExe+$antiExe|Sort-Object -Unique)}
}
# A volatile application identity, not a firewall-state hash. Rule verification
# emits it; normal launch only checks this discovery identity again.
function Discovery-Key($d,[string]$target){
  switch($target){
    'chatgpt'{$main=$d.chat;$version=$d.chatVersion;$pkg=$d.package;$inventory=$d.chatExe;break}
    'antigravity'{$main=$d.anti;$version=$d.antiVersion;$pkg='';$inventory=$d.antiExe;break}
    'chrome'{$main=$d.chrome;$version=$d.chromeVersion;$pkg='';$inventory=@();break}
    default{throw 'Unknown target'}
  }
  $unique=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($p in $inventory){if($p){[void]$unique.Add(([string]$p).ToLowerInvariant())}}
  $names=[string[]]@($unique);[Array]::Sort($names,[StringComparer]::Ordinal)
  $parts=@('pm-discovery-v1',$target,[bool]$main,([string]$main).ToLowerInvariant(),[string]$version,([string]$pkg).ToLowerInvariant())+$names
  $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $parts -Compress))
  $sha=[Security.Cryptography.SHA256]::Create()
  try{return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Old-Gateway-Running{
  $old=Join-Path ([Environment]::GetFolderPath('UserProfile')) 'proxy-gateway\xray.exe'
  foreach($p in Get-Process -Name xray -ErrorAction SilentlyContinue){try{if($p.Path -ieq $old){return $true}}catch{}}
  return $false
}
function Legacy-Markers {
  $old=Join-Path ([Environment]::GetFolderPath('UserProfile')) 'proxy-gateway'
  if((Test-Path -LiteralPath (Join-Path $old 'enabled.flag')) -or (Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath('Startup')) 'ProxyGateway.lnk'))){return $true}
  return (Old-Gateway-Running)
}
function Discovery-Check($d,[string]$target,[bool]$parallel){
  $expected=@{chatgpt=$env:PM_VERIFIED_CHAT;antigravity=$env:PM_VERIFIED_ANTI}
  if($target -eq 'chrome'){$expected.chrome=$env:PM_VERIFIED_CHROME}
  foreach($t in $expected.Keys){
    $key=$expected[$t]
    if($key -cnotmatch '^[0-9a-f]{64}$' -or $key -cne (Discovery-Key $d $t)){return 30}
  }
  if(!$parallel -and (Legacy-Markers)){return 11}
  return 0
}
# Best-effort policy change hint only: never a replacement for full verification.
# RegQueryInfoKeyW gives last-write time for each key and its value entries.
# Only key metadata is read; value contents/rule strings are never retrieved.
function Policy-RegistryStamp {
  if(!('PmRegistryStamp' -as [type])){Add-Type -TypeDefinition 'using Microsoft.Win32;using Microsoft.Win32.SafeHandles;using System;using System.Collections.Generic;using System.Globalization;using System.Runtime.InteropServices;
public static class PmRegistryStamp {
[DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
static extern int RegQueryInfoKeyW(SafeRegistryHandle h,IntPtr cls,IntPtr clsLen,IntPtr reserved,out uint sub,IntPtr maxSub,IntPtr maxClass,out uint values,IntPtr maxName,IntPtr maxValue,IntPtr security,out long stamp);
static string Meta(RegistryKey k,out uint sub) {uint n;long t;IntPtr z=IntPtr.Zero;if(RegQueryInfoKeyW(k.Handle,z,z,z,out sub,z,z,out n,z,z,z,out t)!=0||t<=0)throw new InvalidOperationException("Meta");return t.ToString(CultureInfo.InvariantCulture)+":"+sub.ToString(CultureInfo.InvariantCulture)+":"+n.ToString(CultureInfo.InvariantCulture);}
static void Walk(RegistryKey k,string name,int depth,List<string> result,ref int count) {
if(++count>1024||depth>16)throw new InvalidOperationException("Limit");uint sub;string first=Meta(k,out sub);string[] children=k.GetSubKeyNames();if(children.Length!=sub)throw new InvalidOperationException("Changed");Array.Sort(children,StringComparer.OrdinalIgnoreCase);result.Add(name.ToLowerInvariant());result.Add(first);
foreach(string child in children){using(RegistryKey c=k.OpenSubKey(child,false)){if(c==null)throw new InvalidOperationException("Changed");Walk(c,name+"\\"+child,depth+1,result,ref count);}}
uint ignored;if(first!=Meta(k,out ignored))throw new InvalidOperationException("Changed");
}
public static string[] Capture(){var r=new List<string>();int count=0;using(RegistryKey h=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64)){
string[] roots={@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy",@"SOFTWARE\Policies\Microsoft\WindowsFirewall"};
for(int i=0;i<roots.Length;i++){using(RegistryKey k=h.OpenSubKey(roots[i],false)){if(k==null){if(i==0)throw new InvalidOperationException("Local");r.Add("absent:"+roots[i].ToLowerInvariant());}else Walk(k,roots[i],0,r,ref count);}}
}return r.ToArray();}
}'}
  return [PmRegistryStamp]::Capture()
}
# Documented read-only INetFwPolicy2 properties; no rule enumeration, filter
# associations or modification. Includes service health and current profiles.
function Policy-Status {
  $result=@()
  foreach($n in 'BFE','MpsSvc'){
    $svc=Get-Service -Name $n -ErrorAction Stop
    if(!$svc -or $null -eq $svc.Status){throw 'Service status unavailable'}
    $result+=@($n,$svc.Status.ToString())
  }
  $policy=$null;$rules=$null
  try{
    $policy=New-Object -ComObject 'HNetCfg.FwPolicy2' -ErrorAction Stop
    $current=$policy.CurrentProfileTypes;$modify=$policy.LocalPolicyModifyState
    if($null -eq $current -or $current -notin 1,2,3,4,5,6,7 -or $null -eq $modify -or $modify -notin 0,1,2){throw 'Firewall summary unavailable'}
    $rules=$policy.Rules;$count=$rules.Count
    if($null -eq $count -or [int]$count -lt 0){throw 'Rule count unavailable'}
    $result+=@([int]$current,[int]$modify,[int]$count)
    foreach($profile in 1,2,4){
      $enabled=$policy.FirewallEnabled($profile);$in=$policy.DefaultInboundAction($profile);$out=$policy.DefaultOutboundAction($profile)
      if($null -eq $enabled -or $null -eq $in -or $null -eq $out -or $in -notin 0,1 -or $out -notin 0,1){throw 'Profile summary unavailable'}
      $result+=@($profile,[bool]$enabled,[int]$in,[int]$out)
    }
  }finally{
    if($null -ne $rules){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($rules)}
    if($null -ne $policy){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($policy)}
  }
  return $result
}
function Policy-Legacy {
  # Task presence/enabled or running state is a hint, not rule inspection.
  $tasks=@()
  try{$tasks=@(Get-ScheduledTask -TaskName 'ProxyGateway-KillSwitch' -ErrorAction Stop)}
  catch{if($_.CategoryInfo.Category -ne 'ObjectNotFound'){throw}}
  if($tasks.Count -gt 32){throw 'Legacy task limit'}
  $taskText=[Collections.Generic.List[string]]::new()
  foreach($task in $tasks){
    if($null -eq $task.Settings.Enabled -or $null -eq $task.State){throw 'Legacy task state unavailable'}
    $taskText.Add(([string]$task.TaskPath).ToLowerInvariant()+':'+[bool]($task.Settings.Enabled -or $task.State -eq 'Running'))
  }
  $sorted=$taskText.ToArray();[Array]::Sort($sorted,[StringComparer]::Ordinal)
  return @([bool](Legacy-Markers))+$sorted
}
function Policy-Digest($parts){
  $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $parts -Compress -Depth 6))
  $sha=[Security.Cryptography.SHA256]::Create()
  try{return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Policy-Stamp {
  $script:policyGuard=$null
  try{
    $reg=@(Policy-RegistryStamp);$status=@(Policy-Status);$old=@(Policy-Legacy)
    if(!$reg.Count -or !$status.Count -or !$old.Count){return $null}
    # Rule count and selected profile are broad hints only. For a targeted
    # rebase all profiles must still be healthy and local policy modifiable.
    if($status.Count -eq 19 -and $status[1] -eq 'Running' -and $status[3] -eq 'Running' -and $status[5] -eq 0 -and $status[8] -eq $true -and $status[12] -eq $true -and $status[16] -eq $true){
      $script:policyGuard=Policy-Digest ([ordered]@{critical=@($status[0..3])+@($status[5])+@($status[7..18]);legacy=$old})
    }
    return (Policy-Digest ([ordered]@{schema='pm-policy-hint-v1';registry=$reg;status=$status;legacy=$old}))
  }catch{return $null}
}
function Policy-Signal($d,[string]$stamp){
  if($stamp -cnotmatch '^[0-9a-f]{64}$'){return $null}
  try{return (Policy-Digest @('pm-full-hint-v1',$stamp,(Discovery-Key $d 'chatgpt'),(Discovery-Key $d 'antigravity'),(Discovery-Key $d 'chrome')))}catch{return $null}
}
function Legacy {
  if(@(Get-NetFirewallRule -DisplayGroup 'ProxyGateway-KillSwitch' -ErrorAction SilentlyContinue).Count -gt 0){return $true}
  $task=Get-ScheduledTask -TaskName 'ProxyGateway-KillSwitch' -ErrorAction SilentlyContinue|Select-Object -First 1
  if($task -and ($task.Settings.Enabled -or $task.State -eq 'Running')){return $true}
  return (Legacy-Markers)
}
function Trusted-Icon([string]$path){
  if(!$path -or $path -notmatch '^[A-Za-z]:\\' -or !(Test-Path -LiteralPath $path -PathType Leaf)){return $false}
  if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){return $false}
  if(!('PmNativeIcon' -as [type])){Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class PmNativeIcon{[DllImport("shell32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]public static extern uint ExtractIconExW(string file,int index,IntPtr large,IntPtr small,uint count);}'}
  return ([PmNativeIcon]::ExtractIconExW($path,-1,[IntPtr]::Zero,[IntPtr]::Zero,0) -gt 0)
}
function Original-Icon([string]$target,[string]$manager){
  try{
    $d=Discover
    $path=switch($target){'chatgpt'{$d.chat};'antigravity'{$d.anti};'chrome'{$d.chrome};default{$null}}
    if(Trusted-Icon $path){return @{location=($path+',0');original=$true}}
  }catch{}
  return @{location=($manager+',0');original=$false}
}
function Write-NewShortcut($shell,[string]$file,[string]$manager,[string]$arguments,[string]$icon){
  $temporary=Join-Path ([IO.Path]::GetDirectoryName($file)) ('.pm-shortcut-'+[Guid]::NewGuid().ToString('N')+'.lnk')
  try{
    $s=$shell.CreateShortcut($temporary)
    $s.TargetPath=$manager;$s.Arguments=$arguments;$s.WorkingDirectory=[IO.Path]::GetDirectoryName($manager);$s.IconLocation=$icon;$s.Save()
    try{[IO.File]::Move($temporary,$file)}catch [IO.IOException]{exit 13}
  }finally{if([IO.File]::Exists($temporary)){[IO.File]::Delete($temporary)}}
}
function Rule-Name([string]$path){
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$h=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($path.ToLowerInvariant()))).Replace('-','').ToLowerInvariant();$prefix+$h.Substring(0,32)}
  finally{$sha.Dispose()}
}
function Profiles-OK{
  foreach($n in 'BFE','MpsSvc'){if((Get-Service -Name $n).Status -ne 'Running'){return $false}}
  $ps=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
  if($ps.Count -ne 3){return $false}
  $seen=@{}
  foreach($p in $ps){
    $name=[string]$p.Name
    if($name -notin 'Domain','Private','Public' -or $seen.ContainsKey($name) -or [string]$p.Enabled -ne 'True' -or [string]$p.AllowLocalFirewallRules -notin 'True','NotConfigured' -or !$p.PSObject.Properties['DisabledInterfaceAliases']){return $false}
    foreach($alias in $p.DisabledInterfaceAliases){if($alias -and $alias -ne 'NotConfigured'){return $false}}
    $seen[$name]=$true
  }
  return $true
}
function Rule-OK([string]$path,[string]$store,[string]$package=''){
  $script:storeCode=if($store -eq 'ActiveStore'){25}else{24}
  $id=if($package){Rule-Name ("package:"+$package)}else{Rule-Name $path}
  $r=@(Get-NetFirewallRule -Name $id -PolicyStore $store -ErrorAction SilentlyContinue)
  if($r.Count -ne 1 -or $r[0].Name -ne $id){return $false}
  return (Test-Rule $r[0] $path $package $store $group $addresses)
}
function Test-Rule {
  param($r,$path,$package,$store,$group,$addresses)
  $ErrorActionPreference='Stop';$script:ruleReason='mismatch'
  if($r.Group -ne $group -or $r.Enabled.ToString() -ne 'True' -or $r.Direction.ToString() -ne 'Outbound' -or $r.Action.ToString() -ne 'Block' -or $r.Profile.ToString() -ne 'Any'){return $false}
  $x=@($r|Get-NetFirewallApplicationFilter -PolicyStore $store -ErrorAction Stop);if($x.Count -ne 1){$script:ruleReason='filter_count';return $false};$a=$x[0]
  if($package){if($a.Program -and $a.Program -ne 'Any'){return $false};if($a.Package -ne $package){return $false}}elseif($a.Program -ine $path -or ($a.Package -and $a.Package -ne 'Any')){return $false}
  $x=@($r|Get-NetFirewallAddressFilter -PolicyStore $store -ErrorAction Stop);if($x.Count -ne 1){$script:ruleReason='filter_count';return $false};$f=$x[0]
  if(@($f.LocalAddress).Count -ne 1 -or $f.LocalAddress -ne 'Any'){return $false}
  $remote=@($f.RemoteAddress|ForEach-Object{switch($_){
    {$_ -in '::/0','0:0:0:0:0:0:0:0/0'}{'::/1';'8000::/1';break}
    '0:0:0:0:0:0:0:0/1'{'::/1';break}
    '8000:0:0:0:0:0:0:0/1'{'8000::/1';break}
    default{$_}
  }})
  if(@(Compare-Object @($addresses|Sort-Object) @($remote|Sort-Object)).Count){return $false}
  $x=@($r|Get-NetFirewallPortFilter -PolicyStore $store -ErrorAction Stop);if($x.Count -ne 1){$script:ruleReason='filter_count';return $false};$p=$x[0]
  if($p.Protocol.ToString() -ne 'Any' -or $p.LocalPort -ne 'Any' -or $p.RemotePort -ne 'Any'){return $false}
  $x=@($r|Get-NetFirewallServiceFilter -PolicyStore $store -ErrorAction Stop);if($x.Count -ne 1){$script:ruleReason='filter_count';return $false};$sf=$x[0]
  if($sf.Service -ne 'Any'){return $false}
  $x=@($r|Get-NetFirewallInterfaceTypeFilter -PolicyStore $store -ErrorAction Stop);if($x.Count -ne 1){$script:ruleReason='filter_count';return $false};$it=$x[0]
  if($it.InterfaceType -ne 'Any'){return $false}
  $x=@($r|Get-NetFirewallInterfaceFilter -PolicyStore $store -ErrorAction Stop);if($x.Count -ne 1){$script:ruleReason='filter_count';return $false};$i=$x[0]
  if($i.InterfaceAlias -ne 'Any'){return $false}
  $x=@($r|Get-NetFirewallSecurityFilter -PolicyStore $store -ErrorAction Stop);if($x.Count -ne 1){$script:ruleReason='filter_count';return $false};$sec=$x[0]
  foreach($n in 'LocalUser','RemoteUser','RemoteMachine'){if($sec.$n -and $sec.$n -ne 'Any'){return $false}}
  if($sec.Authentication -and $sec.Authentication.ToString() -notin @('NotRequired','None')){return $false}
  if($sec.Encryption -and $sec.Encryption.ToString() -notin @('NotRequired','None')){return $false}
  if($script:collectEvidence){$script:rowEvidence=Measure-RuleEvidence $store $r @($a,$f,$p,$sf,$it,$i,$sec)}
  return $true
}
function Test-Pairs($items,$context=$null){
  # Local trusted module must be loaded in every runspace BEFORE parallel dispatch.
  # Scope the pool and snapshots to exactly one operation; never reuse on a later launch.
  $own=($null -eq $context);if($own){$context=@{}}
  $pool=$context.pool;$jobs=[Collections.ArrayList]::new();$success=$false
  if(!$context.clock){$context.clock=[Diagnostics.Stopwatch]::StartNew()}
  try{
    if(!$pool){
      $state=[Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
      $state.ImportPSModule(@([IO.Path]::Combine($PSHOME,'Modules','NetSecurity','NetSecurity.psd1')))
      $state.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new('Test-Rule',${function:Test-Rule}.ToString()))
      if($Mode -eq 'inspect' -and ${function:Measure-RuleEvidence}){$state.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new('Measure-RuleEvidence',${function:Measure-RuleEvidence}.ToString()))}
      $pool=[RunspaceFactory]::CreateRunspacePool(1,4,$state,$Host)
      $pool.Open();$context.pool=$pool
    }
    $next=0
    while($next -lt $items.Count -or $jobs.Count){
      while($jobs.Count -lt 4 -and $next -lt $items.Count){
        $p=[PowerShell]::Create();$job=@{p=$p;h=$null};[void]$jobs.Add($job);$p.RunspacePool=$pool
        [void]$p.AddScript('param($q,$group,$addresses,$collect);$script:collectEvidence=$collect;$keys=@();foreach($s in "PersistentStore","ActiveStore"){
          $code=if($s -eq "ActiveStore"){25}else{24};$script:ruleReason="mismatch"
          try{$script:rowEvidence=$null;if(Test-Rule $q[$s] $q.path $q.pkg $s $group $addresses){if($script:rowEvidence){$keys+=@($script:rowEvidence)};continue}}
          catch{if($_.CategoryInfo.Category -eq "PermissionDenied" -or $_.FullyQualifiedErrorId -match "0x80070005"){$code=26;$script:ruleReason="access"}else{$code=29;$script:ruleReason="query_failed"}}
          return [pscustomobject]@{code=$code;store=$s;reason=$script:ruleReason}
        };return [pscustomobject]@{code=0;store="";reason="";keys=$keys}').AddArgument($items[$next]).AddArgument($group).AddArgument($addresses).AddArgument([bool]($Mode -eq "inspect" -and ${function:Measure-RuleEvidence}))
        $job.h=$p.BeginInvoke();$next++
      }
      $left=[Math]::Max(0,175000-[int]$context.clock.ElapsedMilliseconds)
      $handles=[Threading.WaitHandle[]]@($jobs|ForEach-Object{$_.h.AsyncWaitHandle})
      $done=[Threading.WaitHandle]::WaitAny($handles,$left)
      if($done -eq [Threading.WaitHandle]::WaitTimeout){$script:storeCode=28;$script:verifyStore=$null;$script:verifyReason='timeout';return $false}
      $job=$jobs[$done];$answer=@($job.p.EndInvoke($job.h))
      if($answer.Count -ne 1 -or $answer[0].code -isnot [int]){throw 'Invalid verifier result'}
      $result=$answer[0]
      if($result.code -in 24,25,26,29 -and $result.store -in 'PersistentStore','ActiveStore' -and $result.reason -in 'mismatch','filter_count','access','query_failed'){
        $script:storeCode=$result.code;$script:verifyStore=$result.store;$script:verifyReason=$result.reason;return $false
      }
      if($result.code -ne 0 -or $job.p.HadErrors){throw 'Verifier worker failed'}
      if($null -ne $context.rows){foreach($k in $result.keys){if($k -cmatch '^[a-f0-9]{64}$'){$context.rows.Add($k)}}}
      $job.p.Dispose();$jobs.RemoveAt($done)
      if($script:verifiedTotal -gt 0 -and $Mode -in 'inspect','launch'){$script:verifiedDone++;[Console]::Error.WriteLine(('PMRULE {0}/{1}' -f $script:verifiedDone,$script:verifiedTotal))}
    }
    $success=$true
    return $true
  }catch{
    $script:storeCode=29;$script:verifyStore=$null;$script:verifyReason='runtime';return $false
  }finally{
    # Failure may leave read-only jobs in flight. Never reuse their pool.
    $pending=$false
    foreach($job in $jobs){
      if($job.h -and !$job.h.IsCompleted){$pending=$true;try{[void]$job.p.BeginStop($null,$null)}catch{}}
      else{try{$job.p.Dispose()}catch{}}
    }
    if($pool -and ($own -or !$success)){
      $context.pool=$null
      if($pending){try{[void]$pool.BeginClose($null,$null)}catch{}}else{try{$pool.Dispose()}catch{}}
    }
  }
}
function Close-Verification($context){
  if($context.pool){try{$context.pool.Dispose()}catch{};$context.pool=$null}
}
function Verified($paths,[string]$package='',$context=$null){
  $own=($null -eq $context);if($own){$context=@{}}
  $script:storeCode=14;$script:verifyStore=$null;$script:verifyReason='unverified'
  try{
    if(@($paths).Count -eq 0){$script:storeCode=12;return $false}
    if(!$context.ContainsKey('profiles')){$context.profiles=Profiles-OK}
    if(!$context.profiles){return $false}
    $map=@{}
    foreach($p in $paths){$map[(Rule-Name $p)]=@{path=$p;pkg=''}}
    if($package){$map[(Rule-Name ('package:'+$package))]=@{path='';pkg=$package}}
    foreach($s in 'PersistentStore','ActiveStore'){
      $script:storeCode=if($s -eq 'PersistentStore'){24}else{25}
      $script:verifyStore=$s
      if(!$context.ContainsKey($s)){
        $read=@{list=@();code=0;reason=''}
        try{$read.list=@(Get-NetFirewallRule -Name ($prefix+'*') -PolicyStore $s -ErrorAction Stop)}catch{
          if($_.CategoryInfo.Category -eq 'ObjectNotFound'){$read.code=$script:storeCode;$read.reason='missing'}
          elseif($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match '0x80070005'){$read.code=26;$read.reason='access'}
          else{$read.code=29;$read.reason='query_failed'}
        }
        $context[$s]=$read
      }
      $snapshot=$context[$s]
      if($snapshot.code){$script:storeCode=$snapshot.code;$script:verifyReason=$snapshot.reason;return $false}
      foreach($r in $snapshot.list){
        $q=$map[[string]$r.Name];if(!$q){continue}
        if($q.ContainsKey($s)){$script:verifyReason='duplicate';return $false};$q[$s]=$r
      }
      foreach($q in $map.Values){if(!$q.ContainsKey($s)){$script:verifyReason='missing';return $false}}
    }
    $script:verifyStore=$null
    return (Test-Pairs @($map.Values) $context)
  }finally{if($own){Close-Verification $context}}
}
function Inspect-Protection($d,$legacy,$parallel,$checkChat,$checkAnti){
  # If legacy policy exists, accepting it requires all installed protected targets.
  if($legacy -and $parallel){$checkChat=$true;$checkAnti=$true}
  $checkChat=$checkChat -and [bool]$d.chat;$checkAnti=$checkAnti -and [bool]$d.anti
  $script:verifiedDone=0;$script:verifiedTotal=0
  if($checkChat){$script:verifiedTotal+=@($d.chatExe).Count+[int][bool]$d.package}
  if($checkAnti){$script:verifiedTotal+=@($d.antiExe).Count}
  if($script:verifiedTotal){[Console]::Error.WriteLine(('PMRULE 0/{0}' -f $script:verifiedTotal))}
  $c=$false;$a=$false;$failure=14;$failureStore=$null;$failureReason='unverified';$context=@{rows=[Collections.Generic.List[string]]::new()}
  try{
    if((!$legacy -or $parallel) -and ($checkChat -or $checkAnti)){
      $context.profiles=Profiles-OK
      if($context.profiles){
        $failure=12
        if($checkChat){
          if($d.chatExe -contains $d.chat){$script:storeCode=14;$c=Verified $d.chatExe $d.package $context;if(!$c){$failure=$script:storeCode;$failureStore=$script:verifyStore;$failureReason=$script:verifyReason}}
          else{$failure=12;$failureStore=$null;$failureReason='unverified'}
        }
        if($checkAnti){
          # A known mismatch in the second target must not hide an unknown
          # outcome (access, timeout or provider failure) in the first target.
          if($d.antiExe -contains $d.anti){$script:storeCode=14;$a=Verified $d.antiExe '' $context;if(!$a -and $failure -notin 26,28,29){$failure=$script:storeCode;$failureStore=$script:verifyStore;$failureReason=$script:verifyReason}}
          elseif($failure -notin 26,28,29){$failure=12;$failureStore=$null;$failureReason='unverified'}
        }
      }
    }
  }finally{Close-Verification $context}
  $accepted=$legacy -and $parallel -and ($c -or $a) -and (!$d.chat -or $c) -and (!$d.anti -or $a)
  if($legacy -and !$accepted){$c=$false;$a=$false}
  $owned=$null
  if($script:verifiedTotal -gt 0 -and $context.rows.Count -eq 2*$script:verifiedTotal){
    $rows=$context.rows.ToArray();[Array]::Sort($rows,[StringComparer]::Ordinal);$owned=Policy-Digest $rows
  }
  return @{targetedKey=$owned;verificationCode=$failure;verificationStore=$failureStore;verificationReason=$failureReason;parallel=$accepted;configured=($c -or $a);chatReady=$c;antiReady=$a;chatInstalled=[bool]$d.chat;antiInstalled=[bool]$d.anti;chromeInstalled=[bool]$d.chrome;chatVersion=$d.chatVersion;antiVersion=$d.antiVersion;chromeVersion=$d.chromeVersion;legacy=($legacy -and !$accepted);chatIdentity=(Discovery-Key $d 'chatgpt');antiIdentity=(Discovery-Key $d 'antigravity');chromeIdentity=(Discovery-Key $d 'chrome')}
}
function Any-Running($paths,$includeServices=$false){
  $names=@($paths|ForEach-Object{[IO.Path]::GetFileNameWithoutExtension($_)}|Sort-Object -Unique)
  foreach($proc in Get-Process -ErrorAction SilentlyContinue){
    if($names -contains $proc.ProcessName){
      # The Store package also ships the non-interactive Codex sandbox service.
      # Keep it in the firewall inventory and in checks before removing rules.
      if(!$includeServices -and $proc.ProcessName -ieq 'codex-windows-sandbox-service'){
        try{if($proc.SessionId -eq 0){continue}}catch{}
      }
      $p=$null;try{$p=$proc.Path}catch{}
      if(!$p -or $paths -contains $p){
        $script:blocker=@{name=($proc.ProcessName+'.exe');pid=$proc.Id;unverified=(!$p)}
        return $true
      }
    }
  }
  return $false
}
function Admin-Only {
  $id=[Security.Principal.WindowsIdentity]::GetCurrent()
  if($id.User.Value -ne $ExpectedSid){exit 9}
  $principal=[Security.Principal.WindowsPrincipal]::new($id)
  if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 9}
}
# PM_COMMON_END
try {
  # PM_BEGIN_shortcut
  if($Mode -eq 'shortcut'){
    if($Target -cnotin @('chatgpt','antigravity','chrome')){exit 2}
    $exe=$env:PM_MANAGER_EXE
    if(!$exe -or ![IO.Path]::IsPathRooted($exe) -or !(Test-Path -LiteralPath $exe -PathType Leaf)){exit 2}
    $file=$env:PM_LINK_DESTINATION
    if(!$file -or $file -notmatch '^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\)' -or [IO.Path]::GetExtension($file) -ine '.lnk'){exit 2}
    $tail=if($file -match '^[A-Za-z]:\\'){$file.Substring(3)}else{$file.Substring(2)}
    foreach($part in $tail.Split('\')){
      if(!$part -or $part -match '[\x00-\x1f<>:"/|?*]|[ .]$' -or $part -match '^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]|CONIN\$|CONOUT\$)(?:\.|$)'){exit 2}
    }
    $parent=[IO.Path]::GetDirectoryName($file)
    if(!$parent -or !(Test-Path -LiteralPath $parent -PathType Container)){exit 2}
    
    $existing=Get-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    if($existing -and ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint))){exit 13}
    $shell=New-Object -ComObject WScript.Shell
    $arguments='--launch '+$Target
    $icon=Original-Icon $Target $exe
    if($existing){
      $s=$shell.CreateShortcut($file)
      if($s.TargetPath -ine $exe -or $s.Arguments -cne $arguments){exit 13}
      if($s.IconLocation -ine $icon.location){$s.IconLocation=$icon.location;$s.Save()}
      Write-Result @{originalIcon=[bool]$icon.original;refreshed=$true}
    }
    Write-NewShortcut $shell $file $exe $arguments $icon.location
    Write-Result @{originalIcon=[bool]$icon.original;refreshed=$false}
  }
  # PM_END_shortcut
  # PM_BEGIN_cleanup_check
  if($Mode -eq 'cleanup_check'){
    $rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop|Where-Object{$_.Group -eq $group -and $_.Name -like ($prefix+'*')})
    Write-Result @{owned=($rules.Count -gt 0)}
  }
  # PM_END_cleanup_check
  # PM_BEGIN_cleanup
  if($Mode -eq 'cleanup'){
    Admin-Only
    $d=Discover
    if(Any-Running $d.all $true){exit 10}
    if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){exit 10}
    $rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -Group $group -ErrorAction SilentlyContinue|Where-Object{$_.Name -like ($prefix+'*')})
    foreach($r in $rules){Remove-NetFirewallRule -Name $r.Name -PolicyStore PersistentStore}
    exit 0
  }
  # PM_END_cleanup
  $d=Discover
  # PM_BEGIN_inspect
  if($Mode -eq 'inspect'){
    $beforeStamp=Policy-Stamp;$beforeSignal=Policy-Signal $d $beforeStamp
    $inspection=Inspect-Protection $d (Legacy) $Parallel $true $true
    $rows=$inspection.targetedKey;$inspection.targetedKey=$null;$inspection.policySignal=$null;$inspection.policyStamp=$null
    try{
      $after=Discover;$afterStamp=Policy-Stamp;$afterSignal=Policy-Signal $after $afterStamp
      $changed=($inspection.chatIdentity -cne (Discovery-Key $after 'chatgpt')) -or ($inspection.antiIdentity -cne (Discovery-Key $after 'antigravity')) -or ($inspection.chromeIdentity -cne (Discovery-Key $after 'chrome')) -or ($beforeStamp -and $afterStamp -and $beforeStamp -cne $afterStamp)
      if(!$changed -and $beforeSignal -and $beforeSignal -ceq $afterSignal){$inspection.policySignal=$beforeSignal;$inspection.policyStamp=$beforeStamp;if($rows -and $script:policyGuard){$inspection.targetedKey=Policy-Digest @('pm-owned-guard-v1',$script:policyGuard,$rows)}}
    }catch{$changed=$true}
    if($changed){
      $inspection.verificationCode=29;$inspection.verificationStore=$null;$inspection.verificationReason='runtime'
      $inspection.configured=$false;$inspection.chatReady=$false;$inspection.antiReady=$false;$inspection.parallel=$false
    }
    Write-Result $inspection
  }
  # PM_END_inspect
  # PM_BEGIN_migration_inspect
  if($Mode -eq 'migration_inspect'){
    $legacy=Legacy
    $rules=@(Get-NetFirewallRule -DisplayGroup 'ProxyGateway-KillSwitch' -PolicyStore PersistentStore -ErrorAction SilentlyContinue)
    $active=@(Get-NetFirewallRule -DisplayGroup 'ProxyGateway-KillSwitch' -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    $uncovered=0;$unknown=0
    foreach($r in $rules){
      $a=$r|Get-NetFirewallApplicationFilter
      if(!$a.Program -or $a.Program -eq 'Any' -or ($a.Package -and $a.Package -ne 'Any') -or $r.Direction.ToString() -ne 'Outbound' -or $r.Action.ToString() -ne 'Block'){$unknown++}
      elseif($d.all -notcontains $a.Program){$uncovered++}
    }
    $task=Get-ScheduledTask -TaskName 'ProxyGateway-KillSwitch' -ErrorAction SilentlyContinue|Select-Object -First 1
    $old=Join-Path ([Environment]::GetFolderPath('UserProfile')) 'proxy-gateway'
    $running=Any-Running $d.all
    Write-Result @{present=$legacy;ruleCount=$rules.Count;activeRuleCount=$active.Count;uncovered=$uncovered;unknown=$unknown;taskPresent=[bool]$task;taskRunning=[bool]($task -and $task.State -eq 'Running');taskEnabled=[bool]($task -and $task.Settings.Enabled);gatewayRunning=[bool](Old-Gateway-Running);appsRunning=[bool]$running;blocker=$script:blocker;flagPresent=[bool](Test-Path -LiteralPath (Join-Path $old 'enabled.flag'));startupPresent=[bool](Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath('Startup')) 'ProxyGateway.lnk'))}
  }
  # PM_END_migration_inspect
  # PM_BEGIN_prepare_transition
  if($Mode -eq 'prepare_transition'){
    function Request-Close($d,$session,$sid,$forceApps='',$before=$null){
      if(!$sid -or $null -eq $session){return}
      $paths=@{ChatGPT=$d.chat;Antigravity=$d.anti}
      foreach($proc in Get-Process -ErrorAction SilentlyContinue){
        try{
          $expected=$paths[$proc.ProcessName]
          if(!$expected -or $proc.SessionId -ne $session -or $proc.Path -ine $expected){continue}
          if($forceApps){
            if($forceApps -ne 'both' -and !(($forceApps -eq 'chat' -and $proc.ProcessName -eq 'ChatGPT') -or ($forceApps -eq 'anti' -and $proc.ProcessName -eq 'Antigravity'))){continue}
            if(!$before -or !$proc.StartTime -or $proc.StartTime.ToUniversalTime() -ge $before){continue}
            # Pin the process object before the owner check. Never kill by name or recycled PID.
            if(!$proc.Handle -or $proc.HasExited){continue}
          }elseif($null -eq $proc.MainWindowHandle -or $proc.MainWindowHandle -eq [IntPtr]::Zero){continue}
          $item=Get-CimInstance Win32_Process -Filter ("ProcessId="+$proc.Id) -Property ProcessId -ErrorAction Stop
          $owner=Invoke-CimMethod -InputObject $item -MethodName GetOwnerSid -ErrorAction Stop
          if($owner.ReturnValue -ne 0 -or $owner.Sid -ne $sid -or $proc.HasExited -or $proc.Path -ine $expected){continue}
          if($forceApps){$proc.Kill()}else{[void]$proc.CloseMainWindow()}
        }catch{continue}
      }
    }
    if(!(Legacy)){exit 11}
    if(!$d.all.Count){exit 12}
    if(!(Profiles-OK)){exit 14}
    $before=$null
    if($ForceApps){$before=[DateTimeOffset]::FromUnixTimeMilliseconds([long]$env:PM_BEFORE_MS).UtcDateTime}
    Request-Close $d ([Diagnostics.Process]::GetCurrentProcess().SessionId) ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) $ForceApps $before
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while(Any-Running $d.all){
      if($timer.Elapsed.TotalSeconds -ge 12){
        $first=$script:blocker
        Write-Result @{chat=[bool](Any-Running $d.chatExe);anti=[bool](Any-Running $d.antiExe);blocker=$first}
      }
      Start-Sleep -Milliseconds 300
    }
    Write-Result @{chat=$false;anti=$false}
  }
  # PM_END_prepare_transition
  # PM_BEGIN_preflight
  if($Mode -eq 'preflight'){
    if(Legacy){exit 11}
    if(!$d.all.Count){exit 12}
    if(Any-Running $d.all){exit 10}
    if(!(Profiles-OK)){exit 14}
    exit 0
  }
  # PM_END_preflight
  # PM_BEGIN_setup
  if($Mode -eq 'setup'){
    Admin-Only
    if((Legacy) -ne $Parallel){exit 11}
    if(!$d.all.Count){exit 12}
    if(Any-Running $d.all){exit 10}
    if(!(Profiles-OK)){exit 14}
    $created=@();$failure=21
    try{
      foreach($path in $d.all){
        $name=Rule-Name $path
        $failure=21
        if(Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue){
          if(!(Rule-OK $path 'PersistentStore')){throw 'Own rule conflict'}
          continue
        }
        $failure=22
        New-NetFirewallRule -Name $name -DisplayName ('Proxy Manager: '+[IO.Path]::GetFileName($path)) -Group $group -Direction Outbound -Action Block -Enabled True -Profile Any -Program $path -Protocol Any -RemoteAddress $addresses -PolicyStore PersistentStore|Out-Null
        $created+=$name
      }
      if($d.package){
        $name=Rule-Name ('package:'+$d.package)
        $failure=21
        if(Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue){
          if(!(Rule-OK '' 'PersistentStore' $d.package)){throw 'Package conflict'}
        }else{
          $failure=23
          New-NetFirewallRule -Name $name -DisplayName 'Proxy Manager: ChatGPT package' -Group $group -Direction Outbound -Action Block -Enabled True -Profile Any -Package $d.package -Protocol Any -RemoteAddress $addresses -PolicyStore PersistentStore|Out-Null
          $created+=$name
        }
      }
      $failure=15;$script:storeCode=14
      if(!(Verified $d.all $d.package)){$failure=$script:storeCode;throw 'Policy not active'}
    }catch{
      if($_.FullyQualifiedErrorId -match '0x80070005'){$failure=26}
      if($failure -in 22,23 -and $_.FullyQualifiedErrorId -match '0x80070057' -and $_.Exception.Message -match 'адрес|address'){$failure=27}
      # Only undo rules created by this invocation, and only while targets remain closed.
      if($created.Count){
        if(Any-Running $d.all $true){$failure+=100}else{
          try{foreach($n in $created){Remove-NetFirewallRule -Name $n -PolicyStore PersistentStore -ErrorAction Stop}}catch{$failure+=100}
        }
      }
      exit $failure
    }
    exit 0
  }
  # PM_END_setup
  # PM_BEGIN_blocker
  if($Mode -eq 'blocker'){
  $paths=switch($Target){'chatgpt'{$d.chatExe} 'antigravity'{$d.antiExe} default{$d.all}}
  if(Any-Running @($paths)){Write-Result $script:blocker}
  exit 0
  }
  # PM_END_blocker
  # PM_BEGIN_port_owner
  if($Mode -eq 'port_owner'){
  $listeners=@(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue|Where-Object{$_.LocalAddress -in '127.0.0.1','0.0.0.0','::'})
  if($listeners.Count -eq 1){
    $proc=Get-Process -Id $listeners[0].OwningProcess -ErrorAction SilentlyContinue
    if($proc -and $proc.Id -gt 0){Write-Result @{name=($proc.ProcessName+'.exe');pid=$proc.Id;unverified=$false}}
  }
  exit 0
  }
  # PM_END_port_owner
  # PM_BEGIN_targeted
  if($Mode -eq 'targeted'){
    try{Write-Result @{observation=(Read-TargetSnapshot $d)}}catch{Write-Result @{observation=$null}}
  }
  # PM_END_targeted
  # PM_BEGIN_policy_signal
  if($Mode -eq 'policy_signal'){
    Write-Result @{signal=(Policy-Signal $d (Policy-Stamp))}
  }
  # PM_END_policy_signal
  # PM_BEGIN_policy_stamp
  if($Mode -eq 'policy_stamp'){
    Write-Result @{signal=(Policy-Stamp)}
  }
  # PM_END_policy_stamp
  # PM_BEGIN_inventory
  if($Mode -eq 'inventory'){
    exit (Discovery-Check $d '' $Parallel)
  }
  # PM_END_inventory
  # PM_BEGIN_launch
  if($Mode -eq 'launch'){
    if($Target -notin 'chatgpt','antigravity','chrome'){exit 2}
    $code=Discovery-Check $d $Target $Parallel
    if($code){exit $code}
    $proxy='http://127.0.0.1:'+$port
    $args=@("--proxy-server=$proxy",'--proxy-bypass-list=<-loopback>','--disable-quic','--force-webrtc-ip-handling-policy=disable_non_proxied_udp')
    if($Target -eq 'chatgpt'){
      if(!$d.chat -or $d.chatExe -notcontains $d.chat){exit 16}
      if(Any-Running $d.chatExe){exit 10}
      $exe=$d.chat
    }elseif($Target -eq 'antigravity'){
      if(!$d.anti -or $d.antiExe -notcontains $d.anti){exit 16}
      if(Any-Running $d.antiExe){exit 10}
      $exe=$d.anti
    }elseif($Target -eq 'chrome'){
      if(!$d.chrome){exit 12}
      $exe=$d.chrome
      $data=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ProxyManager-v1\ChromeProxy'
      if(Test-Path -LiteralPath $data){if((Get-Item -LiteralPath $data).Attributes -band [IO.FileAttributes]::ReparsePoint){exit 13}}
      if($data.Contains('"')){exit 13}
      $args+=@(('--user-data-dir="'+$data+'"'),'--disable-extensions','--disable-background-networking','--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"')
    }else{exit 2}
    # These settings are process-scoped; no system proxy modification.
    foreach($key in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'){Set-Item -Path ('Env:'+$key) -Value $proxy}
    Remove-Item Env:NO_PROXY -ErrorAction SilentlyContinue
    foreach($key in 'PM_VERIFIED_CHAT','PM_VERIFIED_ANTI','PM_VERIFIED_CHROME'){Remove-Item -Path ('Env:'+$key) -ErrorAction SilentlyContinue}
    try{Start-Process -FilePath $exe -ArgumentList $args -WorkingDirectory ([IO.Path]::GetDirectoryName($exe)) -WindowStyle Normal -ErrorAction Stop}catch{exit 31}
    exit 0
  }
  # PM_END_launch
  exit 2
}catch{exit 20}

