# Mock-only shortcut regression checks. Never creates a real desktop shortcut,
# invokes actual COM, or changes the real user's files. Original-Icon selection
# is exercised against fake trusted discovery; real icon extraction QA separate.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$t=$null;$e=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$t,[ref]$e)
if($e.Count){throw 'Platform PowerShell syntax invalid'}
$branch=@($ast.FindAll({param($n)
  $n -is [System.Management.Automation.Language.IfStatementAst] -and
  $n.Clauses[0].Item1.Extent.Text -eq '$Mode -eq ''shortcut'''
},$true))
$helper=@($ast.FindAll({param($n)$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Original-Icon'},$true))
if($branch.Count -ne 1 -or $helper.Count -ne 1){throw 'Shortcut branch/icon helper changed; adapt test before executing'}
$allowed=@('Test-Path','Get-Item','Join-Path','New-Object','Original-Icon','Write-Result','Write-NewShortcut')
foreach($cmd in $branch[0].FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
  $name=$cmd.GetCommandName()
  if(!$name -or $name -notin $allowed -or $cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw "Refusing unexpected shortcut command: $name"}
}
foreach($cmd in $helper[0].FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
  $name=$cmd.GetCommandName()
  if(!$name -or $name -notin @('Discover','Trusted-Icon') -or $cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw "Refusing unexpected icon command: $name"}
}
$sourceBranch=$branch[0].Extent.Text
$iconHelper=$helper[0].Extent.Text
$childBase=@'
$ErrorActionPreference="Stop"
$Mode="shortcut"
$env:PM_MANAGER_EXE="C:\FixtureOnly\ProxyManager.exe"
$env:PM_LINK_DESTINATION="C:\FixtureOnly\Chosen folder\Renamed proxy.lnk"
$script:flags=@{exists=$false;reparse=$false;container=$false;target="";args="";missingExe=$false;icon="";cwd="C:\FixtureOnly\Preserved";missingIcon=$false;iconUnavailable=$false;discoverFail=$false;uncIcon=$false}
function Test-Path {param([string]$LiteralPath,$PathType)
  if($LiteralPath.EndsWith(".lnk")){return $script:flags.exists}
  if($LiteralPath.EndsWith(".exe")){return !$script:flags.missingExe}
  return $true
}
function Get-Item {[CmdletBinding()]param([string]$LiteralPath,[switch]$Force)
  if(!$script:flags.exists){return}
  [pscustomobject]@{PSIsContainer=$script:flags.container;Attributes=if($script:flags.reparse){[IO.FileAttributes]::ReparsePoint}else{[IO.FileAttributes]::Normal}}
}
function Discover {
  if($script:flags.discoverFail){throw "synthetic unavailable discovery"}
  $d=@{chat="C:\FixtureOnly\Apps\ChatGPT.exe";anti="C:\FixtureOnly\Apps\Antigravity.exe";chrome="C:\FixtureOnly\Apps\Chrome.exe"}
  if($script:flags.missingIcon){$d.chrome=$null}
  if($script:flags.uncIcon){$d.chrome="\\fixture-invalid\icons\evil.exe"}
  return $d
}
function Trusted-Icon([string]$path){
  return (!$script:flags.iconUnavailable -and $path -in @("C:\FixtureOnly\Apps\ChatGPT.exe","C:\FixtureOnly\Apps\Antigravity.exe","C:\FixtureOnly\Apps\Chrome.exe"))
}
function Write-Result($obj){[pscustomobject]@{kind="result";originalIcon=[bool]$obj.originalIcon;refreshed=[bool]$obj.refreshed}|ConvertTo-Json -Compress;exit 0}
function New-Object {param($ComObject)
  if($ComObject -ne "WScript.Shell"){throw "Fixture refused COM operation"}
  if($script:flags.reparse -or $script:flags.container){throw "COM must not open redirected or directory shortcut"}
  $shell=[pscustomobject]@{}
  $shell|Add-Member -MemberType ScriptMethod -Name CreateShortcut -Value {
    param($File)
    if($File -cne "C:\FixtureOnly\Chosen folder\Renamed proxy.lnk"){throw "unselected shortcut path touched"}
    $lnk=[pscustomobject]@{
      Basename=[IO.Path]::GetFileName($File);TargetPath=$script:flags.target;Arguments=$script:flags.args
      WorkingDirectory=$script:flags.cwd;IconLocation=$script:flags.icon
    }
    $lnk|Add-Member -MemberType ScriptMethod -Name Save -Value {
      [pscustomobject]@{kind="save";base=$this.Basename;target=$this.TargetPath;args=$this.Arguments;cwd=$this.WorkingDirectory;icon=$this.IconLocation}|ConvertTo-Json -Compress
    }
    return $lnk
  }
  return $shell
}
# The production helper's no-replace filesystem operation is tested in the
# isolated physical shortcut fixture. This mock asserts the selected target.
function Write-NewShortcut($shell,[string]$file,[string]$manager,[string]$arguments,[string]$icon){
  $s=$shell.CreateShortcut($file)
  $s.TargetPath=$manager;$s.Arguments=$arguments;$s.WorkingDirectory=[IO.Path]::GetDirectoryName($manager);$s.IconLocation=$icon;$s.Save()
}
'@
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$pass=0;$fail=0
function Check([string]$name,[string]$setup,[int]$expected,[string]$target='',[bool]$original=$true,[bool]$refresh=$false,[int]$saveCount=1){
  try{
    $code=$childBase+[Environment]::NewLine+$iconHelper+[Environment]::NewLine+$setup+[Environment]::NewLine+$sourceBranch
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $output=@(& $ps -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>$null)
    $exitCode=$LASTEXITCODE
    if($exitCode -ne $expected){throw "unexpected child exit $exitCode, expected $expected"}
    if($expected -eq 0){
      $objects=@($output|ConvertFrom-Json)
      $result=@($objects|Where-Object kind -eq 'result');$saved=@($objects|Where-Object kind -eq 'save')
      if($result.Count -ne 1 -or $result[0].originalIcon -ne $original -or $result[0].refreshed -ne $refresh){throw 'wrong shortcut result metadata'}
      if($saved.Count -ne $saveCount){throw "unexpected Save count $($saved.Count), expected $saveCount"}
      if($saveCount){
        $x=$saved[0]
        $filename='Renamed proxy.lnk'
        $icon=if($original){@{chatgpt='C:\FixtureOnly\Apps\ChatGPT.exe,0';antigravity='C:\FixtureOnly\Apps\Antigravity.exe,0';chrome='C:\FixtureOnly\Apps\Chrome.exe,0'}[$target]}else{'C:\FixtureOnly\ProxyManager.exe,0'}
        $cwd=if($refresh){'C:\FixtureOnly\Preserved'}else{'C:\FixtureOnly'}
        if($x.base -ne $filename -or $x.target -ne 'C:\FixtureOnly\ProxyManager.exe' -or
           $x.args -ne ('--launch '+$target) -or $x.cwd -ne $cwd -or $x.icon -ne $icon){throw 'mock shortcut fields wrong'}
      }
    }elseif($output.Count){throw 'Unexpected mock shortcut Save/result on refusal'}
    $script:pass++; "PASS $name"
  }catch{
    $script:fail++; "FAIL $name : $($_.Exception.Message)"
  }
}
Check 'new ChatGPT original icon, stable manager target' '$Target="chatgpt"' 0 'chatgpt'
Check 'new Antigravity original icon, stable manager target' '$Target="antigravity"' 0 'antigravity'
Check 'new Chrome original icon, stable manager target' '$Target="chrome"' 0 'chrome'
Check 'missing trusted app falls back manager icon' '$Target="chrome";$script:flags.missingIcon=$true' 0 'chrome' $false
Check 'no embedded resource falls back manager icon' '$Target="chrome";$script:flags.iconUnavailable=$true' 0 'chrome' $false
Check 'failed discovery falls back manager icon' '$Target="chrome";$script:flags.discoverFail=$true' 0 'chrome' $false
Check 'untrusted network icon refused with safe fallback' '$Target="chrome";$script:flags.uncIcon=$true' 0 'chrome' $false
Check 'unknown target denied' '$Target="other"' 2
Check 'relative manager path denied' '$Target="chrome";$env:PM_MANAGER_EXE="relative.exe"' 2
Check 'missing manager exe denied' '$Target="chrome";$script:flags.missingExe=$true' 2
Check 'missing selected location denied' '$Target="chrome";$env:PM_LINK_DESTINATION=""' 2
Check 'relative selected location denied' '$Target="chrome";$env:PM_LINK_DESTINATION="Renamed proxy.lnk"' 2
Check 'wrong extension denied' '$Target="chrome";$env:PM_LINK_DESTINATION="C:\FixtureOnly\Chosen folder\Renamed proxy.txt"' 2
Check 'foreign existing shortcut untouched' '$Target="chrome";$script:flags.exists=$true;$script:flags.target="C:\FixtureOnly\Other.exe";$script:flags.args="--launch chrome"' 13
Check 'matching target wrong args untouched' '$Target="chrome";$script:flags.exists=$true;$script:flags.target=$env:PM_MANAGER_EXE;$script:flags.args="--other"' 13
Check 'existing reparse shortcut denied before COM' '$Target="chrome";$script:flags.exists=$true;$script:flags.reparse=$true;$script:flags.target=$env:PM_MANAGER_EXE;$script:flags.args="--launch chrome"' 13
Check 'directory collision denied before COM' '$Target="chrome";$script:flags.exists=$true;$script:flags.container=$true' 13
Check 'matching existing manager icon refreshed only on explicit action' '$Target="chrome";$script:flags.exists=$true;$script:flags.target=$env:PM_MANAGER_EXE;$script:flags.args="--launch chrome";$script:flags.icon="C:\FixtureOnly\ProxyManager.exe,0"' 0 'chrome' $true $true 1
Check 'matching existing stale original icon refreshed, preserves working directory' '$Target="chatgpt";$script:flags.exists=$true;$script:flags.target=$env:PM_MANAGER_EXE;$script:flags.args="--launch chatgpt";$script:flags.icon="C:\Old\ChatGPT.exe,0"' 0 'chatgpt' $true $true 1
Check 'matching existing correct icon idempotent no rewrite' '$Target="chrome";$script:flags.exists=$true;$script:flags.target=$env:PM_MANAGER_EXE;$script:flags.args="--launch chrome";$script:flags.icon="c:\fixtureonly\apps\chrome.exe,0"' 0 'chrome' $true $true 0
Check 'matching existing fallback unchanged idempotent' '$Target="chrome";$script:flags.exists=$true;$script:flags.target=$env:PM_MANAGER_EXE;$script:flags.args="--launch chrome";$script:flags.icon="C:\FixtureOnly\ProxyManager.exe,0";$script:flags.missingIcon=$true' 0 'chrome' $false $true 0
"$pass/$($pass+$fail) PASS, $fail failed. Mocked shortcuts/icon selection only; no real COM/desktop write."
exit [int]($fail -gt 0)
