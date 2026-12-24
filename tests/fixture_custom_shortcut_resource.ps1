# Isolated actual Windows link QA, never launches any shortcut or installed program.
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$src=[IO.File]::ReadAllText((Join-Path $root 'crates\core\src\controller.rs'))
$m=[regex]::Match($src,'(?s)fn write_custom_shortcut_inner\b.*?let script=r#"(.*?)"#;')
if(!$m.Success){throw 'Custom shortcut provider source missing'}
$body=$m.Groups[1].Value
# Exercise the exact production script. Its only destination is supplied by the
# native Save As path parameter; this fixture restricts all absolute inputs to
# a unique private workspace. Never resolve a real Desktop or use a GUI dialog.
$script=$body
if($script.Contains('GetFolderPath') -or !$script.Contains('$file=$env:PM_LINK_DESTINATION')){throw 'Unexpected link destination source'}
$required=@('$temporary=Join-Path $parent (''.pm-shortcut-''+[Guid]::NewGuid().ToString(''N'')+''.lnk'')','[IO.File]::Move($temporary,$file)','[IO.File]::Delete($temporary)')
foreach($form in $required){if(!$script.Contains($form)){throw 'Temp link creation/atomic move/cleanup scope changed'}}
if(([regex]::Matches($script,'\[IO.File\]::Delete\(')).Count -ne 1 -or ([regex]::Matches($script,'\[IO.File\]::Move\(')).Count -ne 1){throw 'Unexpected file operation'}
# Allow only the precise local-file checks and known shell-link methods from reviewed provider.
$tok=$null;$err=$null;$ast=[System.Management.Automation.Language.Parser]::ParseInput($script,[ref]$tok,[ref]$err)
if($err.Count){throw 'Shortcut provider syntax error'}
$cmds=@('Test-Path','Join-Path','Get-Item','New-Object')
foreach($n in $ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst]},$true)){
 if($n.GetCommandName() -notin $cmds -or $n.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown){throw 'Unreviewed provider command'}
 if($n.GetCommandName() -eq 'New-Object' -and $n.Extent.Text.Trim() -ne 'New-Object -ComObject WScript.Shell'){throw 'Unreviewed COM object'}
}
$allowedMembers=@('GetFileName','GetExtension','GetDirectoryName','IsPathRooted','CreateShortcut','Save','NewGuid','ToString','Move','Exists','Delete','Substring','Split')
foreach($n in $ast.FindAll({param($n)$n -is [Management.Automation.Language.InvokeMemberExpressionAst]},$true)){
 if($n.Member -isnot [Management.Automation.Language.StringConstantExpressionAst] -or $n.Member.Value -notin $allowedMembers){throw "Unreviewed member $($n.Member.Extent.Text)"}
}
# Unique project-owned QA directories; do not clean or alter anything outside.
$qa=(Resolve-Path -LiteralPath (Join-Path $root '.toolchain\qa-v116')).Path
$fixture=Join-Path $qa ('link-scope-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $fixture)
$desktop=Join-Path $fixture 'Custom destination, тест'
[void](New-Item -ItemType Directory -Path $desktop)
$owned=(Resolve-Path -LiteralPath (Join-Path $root 'dist\installer\No Proxy No Party Setup 1.0.0.exe')).Path
if((Get-FileHash -LiteralPath $owned -Algorithm SHA256).Hash -ne 'FA97181A07C3E1BDB4825097C9BB0354B55513A2F66850BC8AE6E9EEDABCA3CD'){throw 'Known 1.0.0 release fixture changed'}
$manager=Join-Path $fixture 'Fixture Manager.exe'
$icon=Join-Path $fixture 'Icon, тест.exe'
Copy-Item -LiteralPath $owned -Destination $manager
Copy-Item -LiteralPath $owned -Destination $icon
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$env:PM_LINK_MANAGER=$manager
$env:PM_LINK_ICON=$icon
$env:PM_LINK_ID='custom-00112233445566778899aabbccddeeff'
function Run([string]$name,[int]$code=0){
  if($name -eq '..\outside.lnk'){ $env:PM_LINK_DESTINATION=$name }
  else {
    if([IO.Path]::IsPathRooted($name) -or [IO.Path]::GetFileName($name) -ne $name){throw 'Fixture path escaped its private directory'}
    $env:PM_LINK_DESTINATION=Join-Path $desktop $name
  }
  $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
  $child=Start-Process -FilePath $ps -ArgumentList @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded) -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput (Join-Path $fixture 'provider.out') -RedirectStandardError (Join-Path $fixture 'provider.err')
  if($child.ExitCode -ne $code){throw ('Unexpected link provider result for '+$name+': '+$child.ExitCode)}
}
$w=New-Object -ComObject WScript.Shell
$name='Fixture, тест.lnk'
Run $name
$link=Join-Path $desktop $name
$info=$w.CreateShortcut($link)
if($info.TargetPath -ine $manager -or $info.Arguments -cne ('--launch '+$env:PM_LINK_ID) -or $info.WorkingDirectory -ine $fixture){throw 'Wrong target or stable launch ID'}
if($info.IconLocation -ine ($icon+',0')){throw 'Wrong custom icon resource location'}
Run $name # idempotent on same owned TargetPath + arguments only
if(@(Get-ChildItem -LiteralPath $desktop -File).Count -ne 1){throw 'Duplicate created'}
$foreign=Join-Path $desktop 'Foreign.lnk'
$other=$w.CreateShortcut($foreign);$other.TargetPath=$icon;$other.Arguments='--unrelated';$other.Save()
$before=(Get-FileHash -LiteralPath $foreign -Algorithm SHA256).Hash
Run 'Foreign.lnk' 13
if((Get-FileHash -LiteralPath $foreign -Algorithm SHA256).Hash -ne $before){throw 'Foreign link overwritten'}
[void](New-Item -ItemType Directory -Path (Join-Path $desktop 'Folder.lnk'))
Run 'Folder.lnk' 13
Run '..\outside.lnk' 2
Run 'wrong-extension.txt' 2
if(Test-Path -LiteralPath (Join-Path $desktop 'wrong-extension.txt')){throw 'Wrong-extension destination written'}
if(Test-Path -LiteralPath (Join-Path $fixture 'outside.lnk')){throw 'Unexpected relative destination created'}
$env:PM_LINK_ID='custom-invalid';Run 'Invalid.lnk' 2
if(Test-Path -LiteralPath (Join-Path $desktop 'Invalid.lnk')){throw 'Invalid stable ID created link'}
$env:PM_LINK_ID='custom-00112233445566778899aabbccddeeff';$env:PM_LINK_ICON=$manager
Run 'Fallback.lnk'
$info=$w.CreateShortcut((Join-Path $desktop 'Fallback.lnk'))
if($info.IconLocation -ine ($manager+',0')){throw 'Fallback manager icon not retained'}
"PASS actual selected-file .lnk in private Unicode directory: manager target + stable ID, Unicode/comma icon resource, matching refresh, foreign/path/ID refusal and manager-icon fallback; no shortcut launched, real Desktop untouched."
