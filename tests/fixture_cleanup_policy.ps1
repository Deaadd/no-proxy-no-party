# Mock-only explicit protection-removal checks; never query or modify Windows
# Firewall, processes, listener table or real app inventory.
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'
$t=$null;$e=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$t,[ref]$e)
if($e.Count){throw 'Platform PowerShell syntax invalid'}
$branch=@($ast.FindAll({param($n)
  $n -is [System.Management.Automation.Language.IfStatementAst] -and
  $n.Clauses[0].Item1.Extent.Text -eq '$Mode -eq ''cleanup'''
},$true))
if($branch.Count -ne 1){throw 'Cleanup branch changed; adapt test before executing'}
$allowed=@('Admin-Only','Discover','Any-Running','Get-NetTCPConnection','Get-NetFirewallRule','Where-Object','Remove-NetFirewallRule')
foreach($cmd in $branch[0].FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
  $name=$cmd.GetCommandName()
  if(!$name -or $name -notin $allowed -or $cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw "Refusing unexpected cleanup command: $name"}
}
$sourceBranch=$branch[0].Extent.Text
$checkBranch=@($ast.FindAll({param($n)
  $n -is [System.Management.Automation.Language.IfStatementAst] -and
  $n.Clauses[0].Item1.Extent.Text -eq '$Mode -eq ''cleanup_check'''
},$true))
if($checkBranch.Count -ne 1){throw 'Cleanup precheck branch changed'}
foreach($cmd in $checkBranch[0].FindAll({param($n)$n -is [System.Management.Automation.Language.CommandAst]},$true)){
  $name=$cmd.GetCommandName()
  if(!$name -or $name -notin @('Get-NetFirewallRule','Where-Object','Write-Result') -or $cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw "Refusing unexpected precheck command: $name"}
}
$sourceCheck=$checkBranch[0].Extent.Text
$childBase=@'
$ErrorActionPreference="Stop"
$Mode="cleanup";$port=18819
$group="ProxyManager-v1-8c3eca73";$prefix="ProxyManager-v1-8c3eca73-"
$script:flags=@{admin=$true;running=$false;occupied=$false;empty=$false;foreignOnly=$false}
function Admin-Only {if(!$script:flags.admin){exit 9}}
function Discover {@{all=@("C:\FixtureOnly\ChatGPT.exe","C:\FixtureOnly\Antigravity.exe")}}
function Any-Running($paths){$script:flags.running}
function Get-NetTCPConnection {
  [CmdletBinding()]param($LocalPort,$State)
  if($LocalPort -ne 18819 -or $State -ne "Listen"){throw "incorrect port gate"}
  if($script:flags.occupied){[pscustomobject]@{OwningProcess=12345}}
}
function Get-NetFirewallRule {
  [CmdletBinding()]param($PolicyStore,$Group)
  if($PolicyStore -ne "PersistentStore" -or ($Group -and $Group -ne $script:group)){throw "incorrect rule scope"}
  if(!$script:flags.empty){
    if(!$script:flags.foreignOnly){[pscustomobject]@{Name=$prefix+"fixture-1";Group=$script:group}}
    [pscustomobject]@{Name="Unrelated-Rule";Group=$script:group};if(!$Group){[pscustomobject]@{Name=$prefix+"foreign";Group="OtherGroup"}}
    if(!$script:flags.foreignOnly){[pscustomobject]@{Name=$prefix+"fixture-2";Group=$script:group}}
  }
}
function Write-Result($obj){$obj|ConvertTo-Json -Compress;exit 0}
function Remove-NetFirewallRule {
  [CmdletBinding()]param($Name,$PolicyStore)
  if($Name -notlike ($prefix+"*") -or $PolicyStore -ne "PersistentStore"){throw "attempted foreign rule removal"}
  # Mock output only; no actual NetSecurity command.
  "MOCK_REMOVE:$Name"
}
'@
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$pass=0;$fail=0
function Check([string]$name,[string]$setup,[int]$expected,[int]$removed=0){
  try{
    $code=$childBase+[Environment]::NewLine+$setup+[Environment]::NewLine+$sourceBranch
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $output=@(& $ps -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>$null)
    $exitCode=$LASTEXITCODE
    if($exitCode -ne $expected){throw "unexpected child exit $exitCode, expected $expected"}
    if($output.Count -ne $removed){throw "unexpected mocked removal count"}
    if($removed -eq 2 -and ($output -notcontains 'MOCK_REMOVE:ProxyManager-v1-8c3eca73-fixture-1' -or
        $output -notcontains 'MOCK_REMOVE:ProxyManager-v1-8c3eca73-fixture-2')){throw 'wrong rules selected'}
    $script:pass++; "PASS $name"
  }catch{
    $script:fail++; "FAIL $name : $($_.Exception.Message)"
  }
}
Check 'closed targets, no listener: only owned rules removed' '' 0 2
Check 'running application denied' '$script:flags.running=$true' 10
Check 'occupied gateway port denied' '$script:flags.occupied=$true' 10
Check 'admin requirement denied' '$script:flags.admin=$false' 9
Check 'empty policy idempotent' '$script:flags.empty=$true' 0
function CheckPresence([string]$name,[string]$setup,[bool]$expected){
  try{
    $code=$childBase+[Environment]::NewLine+'$Mode="cleanup_check"'+[Environment]::NewLine+$setup+[Environment]::NewLine+$sourceCheck
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $output=@(& $ps -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>$null)
    if($LASTEXITCODE -ne 0 -or $output.Count -ne 1){throw 'precheck yielded no result'}
    $j=$output[0]|ConvertFrom-Json
    if($j.owned -ne $expected){throw 'wrong own-policy presence'}
    $script:pass++; "PASS $name"
  }catch{$script:fail++; "FAIL $name : $($_.Exception.Message)"}
}
CheckPresence 'precheck owned rules detected without admin or removal' '$script:flags.admin=$false' $true
CheckPresence 'precheck ignores foreign rules without admin or removal' '$script:flags.foreignOnly=$true;$script:flags.admin=$false' $false
CheckPresence 'precheck empty policy no admin or removal' '$script:flags.empty=$true;$script:flags.admin=$false' $false
"$pass/$($pass+$fail) PASS, $fail failed. Mocked cleanup only; no real policy queried or modified."
exit [int]($fail -gt 0)


