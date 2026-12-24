[CmdletBinding()]
param([Parameter(Mandatory)][string]$OldSetup,[Parameter(Mandatory)][string]$NewSetup,[Parameter(Mandatory)][string]$Payload,[string]$OldVersion="1.0.0",[string]$NewVersion="1.0.1")
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$tool=(Resolve-Path -LiteralPath (Join-Path $root '.toolchain')).Path
function Under([string]$p,[string]$base){$p.StartsWith($base.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)}
foreach($p in @($OldSetup,$NewSetup)){if(!(Under (Resolve-Path -LiteralPath $p).Path $tool) -or [IO.Path]::GetFileName($p) -ne 'No Proxy No Party QA Setup.exe'){throw 'Only dedicated QA installers allowed'}}
$payload=(Resolve-Path -LiteralPath $Payload).Path
if(!(Under $payload (Resolve-Path -LiteralPath (Join-Path $root 'dist')).Path)){throw 'Only project output allowed'}
$key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{7F82D3A6-B58A-4185-885A-6E2E64F7A69D}_is1'
if(Test-Path -LiteralPath $key){throw 'QA registry entry already exists; not touching it'}
$qaRoot=Join-Path $tool ('qa-upgrade-101-'+[guid]::NewGuid().ToString('N'))
if(!(Under ([IO.Path]::GetFullPath($qaRoot)) $tool) -or (Test-Path -LiteralPath $qaRoot)){throw 'Unsafe QA path'}
$install=Join-Path $qaRoot 'No Proxy No Party QA install'
$settings=Join-Path $qaRoot 'Synthetic preferences'
[void](New-Item -ItemType Directory -Path $settings -Force)
$marker=Join-Path $settings 'fixture-marker.txt'
[IO.File]::WriteAllText($marker,'Synthetic marker. No real preferences or credentials.')
$hash=(Get-FileHash -LiteralPath $marker).Hash
function Invoke-Setup([string]$file,[string]$version){
  $args=@('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NoIcons',('/DIR="'+$install+'"'),('/LOG="'+(Join-Path $qaRoot ("setup-"+$version+".log"))+'"'))
  $p=Start-Process -FilePath $file -ArgumentList $args -WindowStyle Hidden -PassThru -Wait
  if($p.ExitCode -ne 0){throw "QA install failed: $($p.ExitCode)"}
  $reg=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
  if($reg.DisplayVersion -ne $version -or $reg.InstallLocation.TrimEnd('\') -ne $install){throw 'QA version or path mismatch'}
  $exe=Get-Item -LiteralPath (Join-Path $install 'Proxy Manager.exe')
  if($exe.VersionInfo.ProductVersion -ne $version){throw 'QA installed binary version mismatch'}
}
function Remove-QA {
  if(!(Test-Path -LiteralPath $key)){return}
  $reg=Get-ItemProperty -LiteralPath $key
  if($reg.InstallLocation.TrimEnd('\') -ne $install){throw 'Unexpected QA uninstall path; aborting'}
  $uninstaller=Join-Path $install 'unins000.exe'
  if(!(Test-Path -LiteralPath $uninstaller -PathType Leaf)){throw 'QA uninstaller not found'}
  $p=Start-Process -FilePath $uninstaller -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -WindowStyle Hidden -PassThru -Wait
  if($p.ExitCode -ne 0 -or (Test-Path -LiteralPath $key)){throw 'QA uninstall failed'}
}
try{
  Invoke-Setup $OldSetup $OldVersion
  $appMarker=Join-Path $install 'upgrade-marker.synthetic'
  [IO.File]::WriteAllText($appMarker,'Do not erase on update')
  $appHash=(Get-FileHash -LiteralPath $appMarker).Hash
  Invoke-Setup $NewSetup $NewVersion
  if((Get-FileHash -LiteralPath $marker).Hash -ne $hash -or (Get-FileHash -LiteralPath $appMarker).Hash -ne $appHash){throw 'Synthetic upgrade markers changed'}
  $count=0
  foreach($line in Get-Content -LiteralPath (Join-Path $payload 'SHA256SUMS.txt')){
    if($line -notmatch '^([A-Fa-f0-9]{64})  (.+)$'){throw 'Invalid manifest'}
    $expected=$Matches[1];$rel=$Matches[2];$file=[IO.Path]::GetFullPath((Join-Path $install $rel))
    if(!(Under $file $install) -or (Get-FileHash -LiteralPath $file).Hash -ne $expected){throw "QA payload mismatch: $rel"}
    $count++
  }
  Write-Output "QA upgrade $OldVersion -> $NewVersion PASS; $count payload hashes; same directory; both synthetic markers preserved."
  Remove-QA
  if(!(Test-Path -LiteralPath $marker) -or (Get-FileHash -LiteralPath $marker).Hash -ne $hash){throw 'External synthetic marker not preserved by uninstall'}
  Write-Output 'QA uninstall PASS; isolated registry removed; external synthetic marker intact. No application launched.'
}finally{
  if(Test-Path -LiteralPath $key){Remove-QA}
  $resolved=(Resolve-Path -LiteralPath $qaRoot -ErrorAction SilentlyContinue)
  if($resolved -and (Under $resolved.Path $tool) -and [IO.Path]::GetFileName($resolved.Path) -like 'qa-upgrade-101-*'){Remove-Item -LiteralPath $resolved.Path -Recurse -Force}
}
