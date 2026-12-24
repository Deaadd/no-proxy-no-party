# Static custom executable helper. The caller supplies only bounded JSON data,
# never commands, scripts, credentials, proxy addresses or executable arguments.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$group='ProxyManager-Custom-v1-8c3eca73'
$prefix='ProxyManager-Custom-v1-8c3eca73-'
$addresses=@('0.0.0.0-127.0.0.0','127.0.0.2-255.255.255.255','::/1','8000::/1')
$script:collectEvidence=$false
$script:customLocks=[Collections.Generic.List[IDisposable]]::new()
function Custom-Has-Keys($value,[string[]]$keys){
  if($null -eq $value -or $value -isnot [pscustomobject]){return $false}
  $actual=@($value.PSObject.Properties.Name)
  if($actual.Count -ne $keys.Count){return $false}
  foreach($k in $keys){if($actual -cnotcontains $k){return $false}}
  return $true
}
function Custom-Path([string]$p,[bool]$existing){
  if(!$p -or $p.Length -gt 1024 -or $p -cnotmatch '^[A-Za-z]:\\' -or $p.Substring(2).Contains(':') -or $p -match '[\x00-\x1f*?"/<>|]' -or ![IO.Path]::GetExtension($p).Equals('.exe',[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid executable path'}
  if(![IO.Path]::GetFullPath($p).Equals($p,[StringComparison]::OrdinalIgnoreCase)){throw 'Noncanonical executable path'}
  $parts=$p.Substring(3).Split('\')
  foreach($part in $parts){if(!$part -or $part -in '.','..' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part -ieq 'WindowsApps' -or $part -ieq 'System Volume Information'){throw 'Invalid path component'}}
  $root=$p.Substring(0,3)
  if([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed){throw 'Not a fixed local drive'}
  # System/shared runtime and the protected builtin application roots are never
  # selectable through this elevated path. Do not rely solely on browser input.
  $leaf=[IO.Path]::GetFileName($p)
  if($leaf -in 'powershell.exe','powershell_ise.exe','pwsh.exe','cmd.exe','rundll32.exe','regsvr32.exe','wscript.exe','cscript.exe','mshta.exe','conhost.exe','svchost.exe','explorer.exe','dllhost.exe','msiexec.exe','services.exe','wininit.exe','lsass.exe','msedgewebview2.exe','xray.exe','Proxy Manager.exe','proxy-manager.exe','proxy-manager-core.exe','no-proxy-no-party.exe','no proxy, no party.exe','ChatGPT.exe','Antigravity.exe','chrome.exe'){throw 'Shared or builtin executable'}
  $local=[Environment]::GetFolderPath('LocalApplicationData')
  $windows=[Environment]::GetFolderPath('Windows')
  if(!$local -or !$windows){throw 'Known folders unavailable'}
  $deny=@($windows,(Join-Path $local 'Programs\Antigravity'),(Join-Path $local 'Google\Chrome'),(Join-Path $local 'ProxyManager-v1'))
  foreach($base in @([Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86'))){
    if($base){$deny+=@(Join-Path $base 'Google\Chrome');$deny+=@(Join-Path $base 'WindowsApps');$deny+=@(Join-Path $base 'Microsoft\EdgeWebView')}
  }
  foreach($d in $deny){if($p.StartsWith($d.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Reserved app/system path'}}
  $current=$root
  for($ix=0;$ix -lt $parts.Count;$ix++){
    $current=Join-Path $current $parts[$ix]
    try{$item=Get-Item -LiteralPath $current -Force -ErrorAction Stop}catch{
      if(!$existing -and $_.CategoryInfo.Category -eq 'ObjectNotFound'){return}
      throw
    }
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$item.FullName.Equals($current,[StringComparison]::OrdinalIgnoreCase)){throw 'Linked executable path'}
    if(($ix -lt ($parts.Count-1)) -ne [bool]$item.PSIsContainer){throw 'Unexpected path type'}
  }
}
function Open-Custom-Lock($f){
  if(!('PmCustomFileLock' -as [type])){
    Add-Type -TypeDefinition 'using System;using System.IO;using System.Text;using System.Globalization;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;
public static class PmCustomFileLock {
[StructLayout(LayoutKind.Sequential)]struct T{public uint lo,hi;}
[StructLayout(LayoutKind.Sequential)]struct Info{public uint attributes;public T created,access,write;public uint volume,sizeHi,sizeLo,links,indexHi,indexLo;}
[DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder name,uint size,uint flags);
[DllImport("kernel32.dll",ExactSpelling=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
public static FileStream Open(string path,string volume,string index,string bytes,string write){
FileStream f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
try {
StringBuilder b=new StringBuilder(2048);uint n=GetFinalPathNameByHandleW(f.SafeFileHandle,b,(uint)b.Capacity,0);
Info i;if(n==0||n>=b.Capacity||!String.Equals(b.ToString(),@"\\?\"+path,StringComparison.OrdinalIgnoreCase)||!GetFileInformationByHandle(f.SafeFileHandle,out i)||(i.attributes&0x410)!=0||i.links!=1||
N(i.volume)!=volume||N(((ulong)i.indexHi<<32)|i.indexLo)!=index||N(((ulong)i.sizeHi<<32)|i.sizeLo)!=bytes||N(((ulong)i.write.hi<<32)|i.write.lo)!=write)throw new IOException("Identity changed");
return f;
}catch{f.Dispose();throw;}
}
}'
  }
  $script:customLocks.Add([PmCustomFileLock]::Open($f.path,$f.volumeSerial,$f.fileIndex,$f.bytes,$f.lastWrite))
}
function Read-Custom-Input([bool]$existing){
  if(!$script:PM_CUSTOM_DATA_B64 -or $script:PM_CUSTOM_DATA_B64.Length -gt 1400000 -or $script:PM_CUSTOM_DATA_B64 -cnotmatch '^[A-Za-z0-9+/]+={0,2}$'){throw 'Invalid payload'}
  $raw=[Convert]::FromBase64String($script:PM_CUSTOM_DATA_B64)
  if($raw.Length -gt 1048576){throw 'Payload too large'}
  $v=ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false,$true).GetString($raw)) -ErrorAction Stop
  if(!(Custom-Has-Keys $v @('schema','specs')) -or $v.schema -ne 1 -or $v.specs -isnot [Array] -or $v.specs.Count -gt 32){throw 'Invalid inventory'}
  if($Mode -eq 'cleanup_audit'){if($v.specs.Count){throw 'Expected empty inventory'}}
  elseif(!$v.specs.Count -or ($Mode -ne 'verify' -and $v.specs.Count -ne 1)){throw 'Invalid application count'}
  $ids=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  $paths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($spec in $v.specs){
    if(!(Custom-Has-Keys $spec @('id','mainPath','helperPaths','identityDigest','files')) -or $spec.id -isnot [string] -or $spec.id -cnotmatch '^custom-[0-9a-f]{32}$' -or !$ids.Add($spec.id) -or $spec.mainPath -isnot [string] -or $spec.identityDigest -isnot [string] -or $spec.identityDigest -cnotmatch '^[0-9a-f]{64}$' -or $spec.helperPaths -isnot [Array] -or $spec.helperPaths.Count -gt 16 -or $spec.files -isnot [Array]){throw 'Invalid application'}
    $members=@($spec.mainPath)+@($spec.helperPaths)
    $lock=($existing -and $Mode -ne 'running')
    if(($lock -and $spec.files.Count -ne $members.Count) -or (!$lock -and $spec.files.Count)){throw 'Unexpected file identities'}
    for($i=0;$i -lt $members.Count;$i++){
      $p=$members[$i]
      if($p -isnot [string] -or !$paths.Add($p) -or $paths.Count -gt 256){throw 'Duplicate or oversized inventory'}
      Custom-Path $p $existing
      if($lock){
        $f=$spec.files[$i]
        if(!(Custom-Has-Keys $f @('path','volumeSerial','fileIndex','bytes','lastWrite')) -or $f.path -cne $p){throw 'File identity path mismatch'}
        foreach($key in 'volumeSerial','fileIndex','bytes','lastWrite'){
          if($f.$key -isnot [string] -or $f.$key -cnotmatch '^[0-9]{1,20}$'){throw 'Invalid metadata'}
        }
        Open-Custom-Lock $f
      }
    }
  }
  return $v
}
function Custom-Running($spec){
  $paths=@($spec.mainPath)+@($spec.helperPaths)
  $names=@($paths|ForEach-Object{[IO.Path]::GetFileNameWithoutExtension($_)}|Sort-Object -Unique)
  foreach($p in @(Get-Process -ErrorAction Stop)){
    # A running namesake whose real identity cannot be checked is a refusal;
    # no process is killed, and no unrelated executable is ever protected.
    if($names -contains $p.ProcessName){return $true}
  }
  return $false
}
function Custom-Reply($data){$data|ConvertTo-Json -Compress -Depth 6;exit 0}
