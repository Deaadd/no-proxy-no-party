[CmdletBinding()]
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$dist=(Resolve-Path -LiteralPath (Join-Path $root 'dist')).Path
$package=(Resolve-Path -LiteralPath $Directory).Path
if(!$package.StartsWith($dist.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Only newly created project dist packages may be verified'}
if((Get-Item -LiteralPath $package).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Package root is a reparse point'}
$items=@(Get-ChildItem -LiteralPath $package -Recurse -Force)
if(@($items|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Unexpected link inside package'}
$files=@($items|Where-Object{!$_.PSIsContainer}|ForEach-Object{$_.FullName.Substring($package.Length+1)})
$expected=@('Proxy Manager.exe','WebView2Loader.dll','README.md','LICENSE','docs\screenshots\main.png','SHA256SUMS.txt','runtime\xray.exe','runtime\LICENSE-Xray.txt','runtime\README-Xray.md')
$third=Join-Path $root 'third-party'
$thirdItems=@(Get-ChildItem -LiteralPath $third -Recurse -Force)
if(@($thirdItems|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Unexpected link inside notice sources'}
$thirdFiles=@($thirdItems|Where-Object{!$_.PSIsContainer}|ForEach-Object{$_.FullName.Substring($root.Length+1)})
foreach($rel in $thirdFiles){
  if($rel -notmatch '^third-party\\(?:NOTICE\.md|rust-dependencies\.json|Microsoft-WebView2-(?:LICENSE|NOTICE)\.txt|licenses\\[A-Za-z0-9_.+\-]+\\(?:LICEN[CS]E.*|COPYING.*|COPYRIGHT.*|NOTICE.*|AUTHORS.*|SOURCE\.txt))$'){throw "Unexpected non-notice file: $rel"}
}
foreach($must in @('third-party\NOTICE.md','third-party\rust-dependencies.json','third-party\Microsoft-WebView2-LICENSE.txt','third-party\Microsoft-WebView2-NOTICE.txt')){if($must -notin $thirdFiles){throw "Required third-party notice missing: $must"}}
$expected+=@($thirdFiles)
if(@(Compare-Object @($expected|Sort-Object) @($files|Sort-Object)).Count){throw 'Portable file inventory differs from strict allowlist'}
"PASS exact portable inventory ($($files.Count) files; no configs/profile/source/dev artifacts)"
$manifest=Get-Content -LiteralPath (Join-Path $package 'SHA256SUMS.txt') -Encoding UTF8
$seen=@{}
foreach($line in $manifest){
  if($line -notmatch '^([0-9A-Fa-f]{64})  (.+)$'){throw 'Invalid SHA256 manifest line'}
  $hash=$Matches[1];$relative=$Matches[2]
  if($relative -notin $expected -or $relative -eq 'SHA256SUMS.txt' -or $seen.ContainsKey($relative)){throw 'Unexpected or duplicate manifest entry'}
  $real=(Resolve-Path -LiteralPath (Join-Path $package $relative)).Path
  if(!$real.StartsWith($package.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Manifest path escaped package'}
  if((Get-FileHash -LiteralPath $real -Algorithm SHA256).Hash -ne $hash){throw "Manifest hash mismatch: $relative"}
  $seen[$relative]=$true
}
if($seen.Count -ne ($expected.Count-1)){throw 'Incomplete manifest'}
'PASS all SHA-256 manifest entries verified'
$engine=Join-Path $package 'runtime\xray.exe'
if((Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash -ne 'AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB'){throw 'Wrong pinned Xray'}
'PASS pinned Xray identity'
foreach($pair in @(
  @('runtime\LICENSE-Xray.txt','vendor\xray\LICENSE'),
  @('runtime\README-Xray.md','vendor\xray\README.md'),
  @('README.md','README.md'),
  @('Proxy Manager.exe','.toolchain\tauri-target\release\proxy-manager.exe'),
  @('WebView2Loader.dll','.toolchain\tauri-target\release\WebView2Loader.dll')
)){
  $lhs=Join-Path $package $pair[0];$rhs=Join-Path $root $pair[1]
  if((Get-FileHash -LiteralPath $lhs -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $rhs -Algorithm SHA256).Hash){throw "Stale/wrong package copy: $($pair[0])"}
}
'PASS package EXE/loader/source docs and upstream Xray license/readme byte-identical to intended inputs'
foreach($rel in $thirdFiles){
  if((Get-FileHash -LiteralPath (Join-Path $package $rel) -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath (Join-Path $root $rel) -Algorithm SHA256).Hash){throw "Notice source copy mismatch: $rel"}
}
$depFile=Join-Path $package 'third-party\rust-dependencies.json'
$deps=@(Get-Content -LiteralPath $depFile -Raw -Encoding UTF8|ConvertFrom-Json)
$depSeen=@{}
foreach($d in $deps){
  if(!$d.package -or !$d.version -or !$d.license -or !$d.license_files -or $d.package -notmatch '^[A-Za-z0-9_\-]+$' -or $d.version -notmatch '^[A-Za-z0-9_.+\-]+$'){throw 'Invalid/incomplete dependency notice entry'}
  $key=$d.package+'-'+$d.version;if($depSeen.ContainsKey($key)){throw 'Duplicate dependency notice entry'};$depSeen[$key]=$true
  foreach($name in $d.license_files){if($name -notmatch '^(?:LICEN[CS]E.*|COPYING.*|COPYRIGHT.*|NOTICE.*|AUTHORS.*)$' -or $name -match '[\\/]'){throw 'Unsafe dependency license path'};$rel="third-party\licenses\$key\$name";if($rel -notin $thirdFiles){throw "Missing dependency license: $key"}}
}
"PASS $($deps.Count) dependency notice entries and exact source-copy license files; no claim complete legal compliance"
$loader=Join-Path $package 'WebView2Loader.dll'
$sig=Get-AuthenticodeSignature -LiteralPath $loader
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation'){throw 'Missing/invalid Microsoft WebView2 loader signature'}
'PASS Microsoft WebView2Loader Authenticode'
$exe=Join-Path $package 'Proxy Manager.exe'
$version=(Get-Item -LiteralPath $exe).VersionInfo
if($version.ProductName -ne 'No Proxy, No Party' -or $version.FileDescription -ne 'No Proxy, No Party'){throw 'Final display branding missing from actual PE metadata'}
$expectedVersion=(Get-Content -LiteralPath (Join-Path $root 'src-tauri\tauri.conf.json') -Raw -Encoding UTF8 | ConvertFrom-Json).version
if($version.FileVersion -ne $expectedVersion -and $version.FileVersion -ne ($expectedVersion+'.0')){throw "Release PE version mismatch: $($version.FileVersion), expected $expectedVersion"}
"PASS branded PE product/file description: $($version.ProductName), version $($version.FileVersion)"
$managerSignature=(Get-AuthenticodeSignature -LiteralPath $exe).Status
"Manager EXE signature status: $managerSignature (local build, not a publisher-signing claim)"
$obj=Join-Path $root '.toolchain\mingw\mingw64\bin\objdump.exe'
$format=@(& $obj -f $exe)
if($LASTEXITCODE -ne 0 -or !($format -match 'pei-x86-64')){throw 'Wrong PE architecture or unreadable binary'}
$pe=@(& $obj -p $exe)
if($LASTEXITCODE -ne 0 -or !($pe -match 'Subsystem\s+0*2\s+\(Windows GUI\)')){throw 'Production EXE not Windows GUI subsystem'}
$imports=@($pe|ForEach-Object{if($_ -match 'DLL Name:\s*(\S+)'){$Matches[1]}}|Sort-Object -Unique)
if($imports -notcontains 'WebView2Loader.dll'){throw 'Unexpected PE import table'}
foreach($dll in $imports){
  if($dll -match '^(api-ms-|ext-ms-)'){continue}
  if(!(Test-Path -LiteralPath (Join-Path $package $dll) -PathType Leaf) -and 
     !(Test-Path -LiteralPath (Join-Path ([Environment]::SystemDirectory) $dll) -PathType Leaf)){
    throw "Required DLL missing locally: $dll"
  }
}
"PASS PE x64 Windows GUI, imports resolved on this machine ($($imports.Count) distinct DLL/API-set names)"
$expected|Where-Object{$_ -notlike 'third-party\licenses\*'}|ForEach-Object{[pscustomobject]@{File=$_;Bytes=(Get-Item -LiteralPath (Join-Path $package $_)).Length}}|Format-Table -AutoSize
'Portable static package verified. External redistribution/license compliance and other-PC installation are not certified.'





