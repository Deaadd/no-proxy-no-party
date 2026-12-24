# Tests guarded launch/Chrome arguments without launching any apps or reading
# real settings. Runs only the source launch branch in an owned PowerShell child
# with all app/process/filesystem/platform operations mocked.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$t=$null;$e=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$t,[ref]$e)
if($e.Count){throw 'Platform PowerShell syntax invalid'}
$branch=@($ast.FindAll({param($n)
  $n -is [System.Management.Automation.Language.IfStatementAst] -and
  $n.Clauses[0].Item1.Extent.Text -eq '$Mode -eq ''launch'''
},$true))
if($branch.Count -ne 1){throw 'Launch branch changed; adapt test before executing'}
# The child calls only fixture-shadowed commands + pure Join-Path and
# ForEach-Object. Reject unknown or dynamic commands instead of accidentally
# running real system operations after source changes.
$fns=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Discovery-Check','Discovery-Key'},$true))
if($fns.Count -ne 2){throw 'Unexpected discovery functions'}
$allowed=@('Discovery-Check','Discovery-Key','Legacy-Markers','Any-Running','Test-Path','Get-Item','Join-Path','ConvertTo-Json','Set-Item','Remove-Item','Start-Process')
foreach($part in @($branch)+$fns){foreach($cmd in $part.FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
  $name=$cmd.GetCommandName()
  if(!$name -or $name -notin $allowed -or $cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw "Refusing unexpected launch command: $name"}
}}
$sourceFns=$fns.Extent.Text -join [Environment]::NewLine
$sourceBranch=$branch[0].Extent.Text
$childBase=@'
$ErrorActionPreference="Stop"
$Mode="launch";$port=18819;$Parallel=$false
$env:LOCALAPPDATA="C:\FixtureOnly\LOCAL"
$script:flags=@{legacy=$false;running=$false;reparse=$false;rootReparse=$false;startError=$false}
$d=@{
  chat="C:\FixtureOnly\ChatGPT\ChatGPT.exe"
  anti="C:\FixtureOnly\Antigravity\Antigravity.exe"
  chrome="C:\FixtureOnly\Chrome\Application\chrome.exe"
  chatExe=@("C:\FixtureOnly\ChatGPT\ChatGPT.exe")
  antiExe=@("C:\FixtureOnly\Antigravity\Antigravity.exe")
  package="S-1-15-2-1234567";chatVersion="1.2.3";antiVersion="2.3.4";chromeVersion="3.4.5"
}
# Any accidental Firewall access fails in the AST allowlist before executing.
function Legacy-Markers {$script:flags.legacy}
function Any-Running($paths){$script:flags.running}
function Join-Path {param([string]$Path,[string]$ChildPath) if(!$Path -or $ChildPath -ne 'ProxyManager-v1\ChromeProxy'){throw 'unexpected fixture profile subpath'}; [IO.Path]::Combine('C:\FixtureOnly\LOCAL',$ChildPath)}
function Test-Path {param([string]$LiteralPath,$PathType) $true}
function Get-Item {param([string]$LiteralPath)
  $reparse=if($LiteralPath.EndsWith("ChromeProxy")){$script:flags.reparse}else{$script:flags.rootReparse}
  [pscustomobject]@{Attributes=if($reparse){[IO.FileAttributes]::ReparsePoint}else{[IO.FileAttributes]::Directory}}
}
function Set-Item {param($Path,$Value) if($Path -notlike "Env:*"){throw "Fixture refused file mutation"}}
function Remove-Item {[CmdletBinding()]param($Path) if($Path -notlike "Env:*"){throw "Fixture refused file mutation"}}
function Start-Process {
  [CmdletBinding()]param($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle)
  if($script:flags.startError){throw 'fixture start failure'}
  # This is intentionally a mock, never invoke real Start-Process.
  [pscustomobject]@{exe=$FilePath;args=@($ArgumentList);cwd=$WorkingDirectory;style=$WindowStyle}|ConvertTo-Json -Compress
}
'@
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$pass=0;$fail=0
function RunCase([string]$name,[string]$setup,[int]$expected,[string]$target='',[string]$baseline=''){
  try{
    $keys=@'
$env:PM_VERIFIED_CHAT=Discovery-Key $d 'chatgpt'
$env:PM_VERIFIED_ANTI=Discovery-Key $d 'antigravity'
$env:PM_VERIFIED_CHROME=Discovery-Key $d 'chrome'
'@
    $code=@($childBase,$sourceFns,$baseline,$keys,$setup,$sourceBranch) -join [Environment]::NewLine
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $prior=$ErrorActionPreference;$ErrorActionPreference='SilentlyContinue'
    try{$output=@(& $ps -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>$null);$exitCode=$LASTEXITCODE}finally{$ErrorActionPreference=$prior}
    if($exitCode -ne $expected){throw "unexpected child exit $exitCode, expected $expected"}
    if($expected -eq 0){
      if($output.Count -ne 1){throw 'expected exactly one mocked launch'}
      $x=$output[0]|ConvertFrom-Json
      $expectedPath=@{chatgpt='C:\FixtureOnly\ChatGPT\ChatGPT.exe';antigravity='C:\FixtureOnly\Antigravity\Antigravity.exe';chrome='C:\FixtureOnly\Chrome\Application\chrome.exe'}[$target]
      if($x.exe -ne $expectedPath -or $x.style -ne 'Normal'){throw 'wrong synthetic target'}
      foreach($arg in @('--proxy-server=http://127.0.0.1:18819','--proxy-bypass-list=<-loopback>','--disable-quic','--force-webrtc-ip-handling-policy=disable_non_proxied_udp')){
        if($x.args -notcontains $arg){throw "missing expected launch flag $arg"}
      }
      if(@($x.args|Where-Object{$_ -like '*direct://*' -or $_ -eq '--no-proxy-server'}).Count){throw 'direct fallback flag present'}
      $profiles=@($x.args|Where-Object{$_ -like '--user-data-dir=*'})
      if($target -eq 'chrome'){
        if($profiles.Count -ne 1 -or $profiles[0] -ne '--user-data-dir="C:\FixtureOnly\LOCAL\ProxyManager-v1\ChromeProxy"'){throw ("Chrome did not use independent profile: " + ($profiles -join " | ") + "; all synthetic args: " + ($x.args -join " | "))}
        foreach($arg in @('--disable-extensions','--disable-background-networking','--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"')){
          if($x.args -notcontains $arg){throw "missing Chrome-only flag $arg"}
        }
      }elseif($profiles.Count){throw 'Unexpected application profile override'}
    }elseif($output.Count){throw 'Unexpected process launch in denied case'}
    $script:pass++; "PASS $name"
  }catch{
    $script:fail++; "FAIL $name : $($_.Exception.Message)"
  }
}
RunCase 'ChatGPT session-authorized launch args' '$Target="chatgpt"' 0 'chatgpt'
RunCase 'Antigravity session-authorized launch args' '$Target="antigravity"' 0 'antigravity'
RunCase 'Chrome isolated profile arguments' '$Target="chrome"' 0 'chrome'
RunCase 'Missing current-session Chat token denied' '$Target="chatgpt";$env:PM_VERIFIED_CHAT=""' 30
RunCase 'Missing other protected-app token denied' '$Target="chatgpt";$env:PM_VERIFIED_ANTI=""' 30
RunCase 'Invalid token denied' '$Target="chatgpt";$env:PM_VERIFIED_CHAT="arbitrary"' 30
RunCase 'ChatGPT new legacy process/flag denied' '$Target="chatgpt";$script:flags.legacy=$true' 11
RunCase 'Chrome new legacy process/flag denied' '$Target="chrome";$script:flags.legacy=$true' 11
RunCase 'Previously accepted parallel legacy startup allowed' '$Target="chatgpt";$Parallel=$true;$script:flags.legacy=$true' 0 'chatgpt'
RunCase 'Antigravity already running denied without kill' '$Target="antigravity";$script:flags.running=$true' 10
RunCase 'ChatGPT already running denied without kill' '$Target="chatgpt";$script:flags.running=$true' 10
RunCase 'Chrome installation disappeared denied' '$Target="chrome";$d.chrome=$null' 30
RunCase 'Chrome profile reparse rejected' '$Target="chrome";$script:flags.reparse=$true' 13
RunCase 'Other app inventory gained helper, no launch' '$Target="chatgpt";$d.antiExe+=@("C:\FixtureOnly\Antigravity\New.exe")' 30
RunCase 'Selected app disappeared, no launch' '$Target="chatgpt";$d.chat=$null' 30
RunCase 'Previously present other target disappeared' '$Target="chatgpt";$d.anti=$null;$d.antiExe=@()' 30
RunCase 'Newly installed other protected app denied' '$Target="chatgpt";$d.anti="C:\FixtureOnly\Antigravity\Antigravity.exe";$d.antiExe=@($d.anti)' 30 '' '$d.anti=$null;$d.antiExe=@()'
RunCase 'Package SID changed denied' '$Target="chatgpt";$d.package="S-1-15-2-99999"' 30
RunCase 'Version changed denied' '$Target="chatgpt";$d.chatVersion="1.2.4"' 30
RunCase 'Chrome unrelated update does not block ChatGPT' '$Target="chatgpt";$d.chromeVersion="3.4.6"' 0 'chatgpt'
RunCase 'Chrome selected update denied' '$Target="chrome";$d.chromeVersion="3.4.6"' 30
RunCase 'Order case duplicate inventory equivalent' '$Target="chatgpt";$d.chatExe=@($d.chat.ToUpperInvariant(),"C:\FixtureOnly\ChatGPT\Helper.exe",$d.chat)' 0 'chatgpt' '$d.chatExe=@("C:\FixtureOnly\ChatGPT\Helper.exe",$d.chat)'
RunCase 'Post-gate process startup exception distinguished' '$Target="chatgpt";$script:flags.startError=$true' 31
RunCase 'Main absent from matched inventory still denied' '$Target="chatgpt"' 16 '' '$d.chatExe=@("C:\FixtureOnly\ChatGPT\Helper.exe")'
RunCase 'Unknown target denied' '$Target="other"' 2
"$pass/$($pass+$fail) PASS, $fail failed. Mocked launch policy only; no real user profile touched and no real apps launched."
exit [int]($fail -gt 0)


