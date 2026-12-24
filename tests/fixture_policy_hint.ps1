# Synthetic smart hint tests. Only pure digest assembly from source is loaded;
# all registry, COM/service and legacy metadata is supplied by mocks.
$ErrorActionPreference='Stop'
$t=$null;$e=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'),[ref]$t,[ref]$e)
$names=@('Discovery-Key','Policy-Digest','Policy-Stamp','Policy-Signal')
$defs=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names},$true))
if($e.Count -or $defs.Count -ne $names.Count){throw 'Unexpected hint source'}
$allowed=@('ConvertTo-Json','Policy-RegistryStamp','Policy-Status','Policy-Legacy','Policy-Digest','Discovery-Key')
foreach($def in $defs){foreach($cmd in $def.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)){
  if($cmd.GetCommandName() -notin $allowed -or $cmd.InvocationOperator -ne 'Unknown'){throw 'Unmocked hint command'}
}}
. ([scriptblock]::Create(($defs.Extent.Text -join [Environment]::NewLine)))
$d=@{chat='C:\FixtureOnly\chat.exe';chatExe=@('C:\FixtureOnly\chat.exe');chatVersion='1.0';package='S-1-15-2-42';anti=$null;antiExe=@();chrome='C:\FixtureOnly\chrome.exe';chromeVersion='1.0'}
$script:reg=@('root','100:1:5');$script:status=@('BFE','Running','MpsSvc','Running',4,0,500);$script:legacy=@($false,'task:disabled')
$script:fail=''
function Policy-RegistryStamp {if($script:fail -eq 'registry'){$script:reg;throw 'fixture error'};return $script:reg}
function Policy-Status {if($script:fail -eq 'status'){throw 'fixture error'};return $script:status}
function Policy-Legacy {if($script:fail -eq 'legacy'){throw 'fixture error'};return $script:legacy}
$stamp=Policy-Stamp;$signal=Policy-Signal $d $stamp
if($stamp -cnotmatch '^[a-f0-9]{64}$' -or $signal -cnotmatch '^[a-f0-9]{64}$' -or $stamp -ne (Policy-Stamp) -or $signal -ne (Policy-Signal $d $stamp)){throw 'Hint not deterministic'}
$script:reg[1]='101:1:5';if((Policy-Stamp) -eq $stamp){throw 'Same count registry edit missed'};$script:reg[1]='100:1:5'
$script:status[4]=2;if((Policy-Stamp) -eq $stamp){throw 'Active profile change missed'};$script:status[4]=4
$script:status[-1]=501;if((Policy-Stamp) -eq $stamp){throw 'Rule count change missed'};$script:status[-1]=500
$script:legacy[0]=$true;if((Policy-Stamp) -eq $stamp){throw 'Legacy marker change missed'};$script:legacy[0]=$false
$d.chatExe+=@('C:\FixtureOnly\helper.exe');if((Policy-Stamp) -ne $stamp -or (Policy-Signal $d $stamp) -eq $signal){throw 'App update not isolated in combined signal'}
$d.chatExe=@($d.chat);$d.package='S-1-15-2-999';if((Policy-Signal $d $stamp) -eq $signal){throw 'Package change missed'}
foreach($script:fail in 'registry','status','legacy'){if((Policy-Stamp)){throw "Partial provider result accepted: $script:fail"}}
if((Policy-Signal $d $null) -or (Policy-Signal $d 'invalid')){throw 'Unknown stamp accepted'}
# Compile the literal native metadata helper, but do not execute any method.
$native=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Policy-RegistryStamp'},$true))
$add=@($native[0].FindAll({param($n)$n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-Type'},$true))
if($native.Count -ne 1 -or $add.Count -ne 1 -or $add[0].CommandElements.Count -ne 3){throw 'Unexpected native helper'}
$literal=$add[0].CommandElements[2]
if($literal -isnot [Management.Automation.Language.StringConstantExpressionAst]){throw 'Native source not constant'}
Add-Type -TypeDefinition $literal.Value -ErrorAction Stop
if(!('PmRegistryStamp' -as [type])){throw 'Native wrapper not compiled'}
'PASS deterministic policy and combined app hints, same-count edit, profile/count/legacy/package changes, unknown/partial rejection, native metadata wrapper compile-only. No live query.'
