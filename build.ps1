[CmdletBinding()]
param([switch]$UseSystemCompiler,[switch]$DebugFixture,[switch]$CoreOnly)
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$local=Join-Path $root '.toolchain\rust\bin\cargo.exe'
if(!$UseSystemCompiler -and (Test-Path -LiteralPath $local)){
    $rust=Split-Path -Parent $local
    $tools=Join-Path $root '.toolchain\rust\lib\rustlib\x86_64-pc-windows-gnu\bin'
    $mingw=Join-Path $root '.toolchain\mingw\mingw64\bin'
    $env:PATH="$mingw;$rust;$tools;$tools\self-contained;$env:PATH"
    $cargo=$local
    $env:CARGO_HOME=Join-Path $root '.toolchain\cargo-home'
}else{
    $cargo=(Get-Command cargo.exe -ErrorAction Stop).Source
}
$engine=Join-Path $root 'vendor\xray\xray.exe'
if(!(Test-Path -LiteralPath $engine) -or (Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash -ne 'AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB'){throw 'Official pinned engine missing or invalid'}
if($CoreOnly){
    $env:CARGO_TARGET_DIR=Join-Path $root '.toolchain\core-target'
    & $cargo test --manifest-path (Join-Path $root 'crates\core\Cargo.toml') --locked -j 2
    if($LASTEXITCODE -ne 0){throw 'Core tests failed'}
    & $cargo build --manifest-path (Join-Path $root 'crates\core\Cargo.toml') --locked -j 2
    if($LASTEXITCODE -ne 0){throw 'Core build failed'}
    return
}
$env:CARGO_TARGET_DIR=Join-Path $root '.toolchain\tauri-target'
$manifest=Join-Path $root 'src-tauri\Cargo.toml'
$args=@('build','--manifest-path',$manifest,'--locked','-j','2')
if(!$DebugFixture){$args+='--release'}
& $cargo @args
if($LASTEXITCODE -ne 0){throw 'Tauri compilation failed; no release was created'}
if($DebugFixture){'Debug fixture build only; not a production distribution.';return}
$exe=Join-Path $env:CARGO_TARGET_DIR 'release\proxy-manager.exe'
if(!(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'Build did not create an EXE'}
# Build to a new, empty dist directory; never overwrite another published build.
$dest=Join-Path $root ('dist\No Proxy No Party 1.0.1 '+(Get-Date -Format 'yyyyMMdd-HHmmss'))
if(Test-Path -LiteralPath $dest){throw 'Destination exists'}
$rt=Join-Path $dest 'runtime'
[void](New-Item -ItemType Directory -Path $rt -Force)
Copy-Item -LiteralPath $exe -Destination (Join-Path $dest 'Proxy Manager.exe')
$loader=Join-Path (Split-Path -Parent $exe) 'WebView2Loader.dll'
if(Test-Path -LiteralPath $loader -PathType Leaf){
    $sig=Get-AuthenticodeSignature -LiteralPath $loader
    if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation'){throw 'WebView2Loader signature unavailable or invalid'}
    Copy-Item -LiteralPath $loader -Destination (Join-Path $dest 'WebView2Loader.dll')
}
Copy-Item -LiteralPath $engine -Destination (Join-Path $rt 'xray.exe')
Copy-Item -LiteralPath (Join-Path $root 'vendor\xray\LICENSE') -Destination (Join-Path $rt 'LICENSE-Xray.txt')
Copy-Item -LiteralPath (Join-Path $root 'vendor\xray\README.md') -Destination (Join-Path $rt 'README-Xray.md')
Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination (Join-Path $dest 'README.md')
Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $dest
Copy-Item -LiteralPath (Join-Path $root 'docs') -Destination $dest -Recurse
$third=Join-Path $root 'third-party'
if(!(Test-Path -LiteralPath (Join-Path $third 'NOTICE.md')) -or !(Test-Path -LiteralPath (Join-Path $third 'rust-dependencies.json'))){throw 'Third-party notices missing'}
Copy-Item -LiteralPath $third -Destination $dest -Recurse
Get-ChildItem -LiteralPath $dest -Recurse -File | Get-FileHash -Algorithm SHA256 | ForEach-Object {$_.Hash+'  '+$_.Path.Substring($dest.Length+1)}|Set-Content -LiteralPath (Join-Path $dest 'SHA256SUMS.txt') -Encoding utf8
'Portable candidate: '+$dest
'Before distribution, verify native GUI entrypoint/PE/imports and fixtures. No live firewall setup occurs during build.'
