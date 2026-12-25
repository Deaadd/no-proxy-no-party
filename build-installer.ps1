[CmdletBinding()]
param([Parameter(Mandatory)][string]$Payload,[string]$Compiler,[switch]$QA,[string]$Version='1.0.1')
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$payloadPath=(Resolve-Path -LiteralPath $Payload).Path
$dist=(Resolve-Path -LiteralPath (Join-Path $root 'dist')).Path
if(!$payloadPath.StartsWith($dist.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Only validated portable payload under this project dist'}
if(!$Compiler){$Compiler=(Get-Command ISCC.exe -ErrorAction Stop).Source}
$compilerPath=(Resolve-Path -LiteralPath $Compiler).Path
$sig=Get-AuthenticodeSignature -LiteralPath $compilerPath
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Pyrsys B.V.'){throw 'Inno compiler signature invalid'}
if((Get-FileHash -LiteralPath $compilerPath -Algorithm SHA256).Hash -ne 'E0F9F1DC32032650C6629F6DEE41EB6D20BA140E4E3C07C25D8A24F9BA781644'){throw 'Use the verified Inno Setup 7.1.1 compiler or explicitly review newer compiler'}
$manifest=Join-Path $payloadPath 'SHA256SUMS.txt'
if(!(Test-Path -LiteralPath $manifest)){throw 'Hash manifest missing'}
foreach($line in Get-Content -LiteralPath $manifest){
    if($line -notmatch '^([A-Fa-f0-9]{64})  (.+)$'){throw 'Invalid hash row'}
    $expected=$Matches[1];$rel=$Matches[2];$file=[IO.Path]::GetFullPath((Join-Path $payloadPath $rel))
    if(!$file.StartsWith($payloadPath.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe path in manifest'}
    if((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $expected){throw 'Portable payload hash mismatch'}
}
if($Version -notmatch '^\d+\.\d+\.\d+$'){throw 'Invalid version'};if(!$QA -and $Version -ne '1.0.1'){throw 'Production version must match compiled app'}
if(!$QA){
    $appVersion=(Get-Item -LiteralPath (Join-Path $payloadPath 'Proxy Manager.exe')).VersionInfo.FileVersion
    if($appVersion -notin @($Version,"$Version.0")){throw 'Wrong payload version'}
}
$args=@("/DPayloadDir=$payloadPath","/DAppVer=$Version")
if($QA){$args+='/DQA=1';$qaOut=Join-Path $root ('.toolchain\installer-qa-'+$Version);[void](New-Item -ItemType Directory -Path $qaOut -Force);$args+="/O$qaOut"}
$args+=(Join-Path $root 'installer\ProxyManager.iss')
& $compilerPath @args
if($LASTEXITCODE -ne 0){throw 'Installer compilation failed'}
