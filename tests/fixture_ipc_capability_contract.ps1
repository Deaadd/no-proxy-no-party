# Static IPC contract: all native invoke handler commands must have exact manifest and main-window grants.
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$src=[IO.File]::ReadAllText((Join-Path $root 'src-tauri\src\main.rs'))
$build=[IO.File]::ReadAllText((Join-Path $root 'src-tauri\build.rs'))
$h=[regex]::Matches($src,'(?s)invoke_handler\s*\(\s*tauri::generate_handler!\s*\[(.*?)\]\s*\)')
$b=[regex]::Matches($build,'(?s)AppManifest::new\(\)\.commands\s*\(\s*&\[(.*?)\]\s*\)')
if($h.Count -ne 1 -or $b.Count -ne 1){throw 'Ambiguous Tauri handlers/manifest'}
$handlers=@($h[0].Groups[1].Value.Split(',')|ForEach-Object {$_.Trim()}|Where-Object {$_})
$manifest=@([regex]::Matches($b[0].Groups[1].Value,'"([a-z0-9_]+)"')|ForEach-Object {$_.Groups[1].Value})
if(!$handlers.Count -or @($handlers|Where-Object {$_ -cnotmatch '^[a-z0-9_]+$'}).Count){throw 'Unexpected command syntax'}
if($handlers.Count -ne @($handlers|Sort-Object -Unique).Count -or $manifest.Count -ne @($manifest|Sort-Object -Unique).Count){throw 'Duplicate command'}
if(@(Compare-Object @($handlers|Sort-Object) @($manifest|Sort-Object) -CaseSensitive).Count){throw 'Invoke handler and build AppManifest command sets differ'}
$capPath=Join-Path $root 'src-tauri\capabilities\main.json'
$cap=Get-Content -LiteralPath $capPath -Raw -Encoding UTF8|ConvertFrom-Json
if($cap.local -ne $true -or @($cap.windows).Count -ne 1 -or $cap.windows[0] -cne 'main' -or ($cap.PSObject.Properties.Name -contains 'remote')){throw 'Unexpected caller capability scope'}
$expected=@($handlers|ForEach-Object {'allow-'+$_.Replace('_','-')})
$grants=@($cap.permissions)
if($grants.Count -ne @($grants|Sort-Object -Unique).Count -or @(Compare-Object @($expected|Sort-Object) @($grants|Sort-Object) -CaseSensitive).Count){throw 'Main capability grants missing, extra or broad commands'}
if('register_custom_app' -notin $handlers -or 'create_custom_app_shortcut' -notin $handlers -or 'launch_custom_app' -notin $handlers){throw 'Expected custom UI command path missing'}
if(@($handlers|Where-Object {$_ -match 'antigravity_(?:compatibility|patch)|manual_patch'}).Count){throw 'Removed compatibility commands unexpectedly restored'}
"PASS $($handlers.Count) explicit native IPC commands match AppManifest and main-window capability exactly, including custom register/launch/shortcut; no wildcard grants."
