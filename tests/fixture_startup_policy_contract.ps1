# Complement Rust synthetic behavior and provider fixtures with source paths:
# no real Windows calls or production code execution in this script.
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$core=[IO.File]::ReadAllText((Join-Path $root 'crates/core/src/controller.rs'))
$tauri=[IO.File]::ReadAllText((Join-Path $root 'src-tauri/src/main.rs'))
$platform=[IO.File]::ReadAllText((Join-Path $root 'crates/core/src/platform.rs'))
$cache=[IO.File]::ReadAllText((Join-Path $root 'crates/core/src/protection_cache.rs'))
$gateway=[IO.File]::ReadAllText((Join-Path $root 'crates/core/src/gateway.rs'))
function Method($src,$name){
  $matches=@([regex]::Matches($src,'(?m)^    (?:pub(?:\(crate\))? )?fn ([A-Za-z_][A-Za-z0-9_]*)\b'))
  $hit=@($matches|Where-Object {$_.Groups[1].Value -eq $name})
  if($hit.Count -ne 1){throw "Missing or ambiguous method $name"}
  $next=@($matches|Where-Object {$_.Index -gt $hit[0].Index}|Select-Object -First 1)
  $end=if($next.Count){$next[0].Index}else{$src.Length}
  $close=[regex]::Match($src.Substring($hit[0].Index),'(?m)^\}')
  if($close.Success){$end=[Math]::Min($end,$hit[0].Index+$close.Index)}
  return $src.Substring($hit[0].Index,$end-$hit[0].Index)
}
function Count($src,$pattern){return [regex]::Matches($src,$pattern).Count}
function Ordered($src,$patterns,$name){
  $i=0
  foreach($pattern in $patterns){
    $m=[regex]::Match($src.Substring($i),$pattern)
    if(!$m.Success){throw "$name missing ordered gate: $pattern"}
    $i+=$m.Index+$m.Length
  }
}
$deep='self\.refresh\s*\(|platform::(?:inspect|setup|adopt|quick_signal|quick_policy_stamp|targeted_match)\s*\(|\.initialize_protection\s*\(|protection_cache::load\s*\('
foreach($name in 'connect','connect_with_session_verdict','launch_once','tick','snapshot','probe_active','plan_gateway_health_if','accept_gateway_health'){
  if((Method $core $name) -match $deep){throw "Unexpected deep/cache scan in ordinary $name"}
}
# Identity mismatch denies the launch/connect and invalidates the process-local permit.
# In-session actions never reach the full provider or automatically retry it.
foreach($p in @(@('connect_for','connect_with_session_verdict'),@('launch','launch_once'))){
  $s=Method $core $p[0];$op=[regex]::Escape('self.'+$p[1]+'(')
  if($s -match $deep -or (Count $s $op) -ne 1){throw "Unexpected in-session reread/retry $($p[0])"}
}
$launchStep=Method $core 'launch_once'
Ordered $launchStep @('platform::launch\(','platform::launch_protection_lost\(','self\.invalidate_protection\(','self\.stop_gateway\(') 'Identity refusal'
$startup=Method $core 'initialize_protection'
if((Count $startup 'self\.refresh\s*\(') -ne 1 -or (Count $startup 'platform::quick_signal\b') -ne 1 -or (Count $startup 'platform::targeted_match\b') -ne 1){throw 'Startup must choose exactly one fast candidate, at most one targeted comparison, or one full fallback'}
Ordered $startup @('if self\.startup_inspection_attempted','self\.startup_inspection_attempted\s*=\s*true','self\.check_interval\s*!=\s*CheckInterval::Startup','protection_cache::load\(','let signal=platform::quick_signal\(','accept_startup_candidate\(','\.matches_signal\(','next_full_at\(','protection_cache::record_observed\(','fast\.or_else','if proof\.matches_signal\(signal\)\{return None','platform::targeted_match\(&proof\.inspection\)\?','current\.policy_signal\.as_ref\(\)!=Some\(signal\)\{return None','next_full_at\(','protection_cache::record_rebased\(','self\.apply_observation\(inspection,Some\(proof\.checked_at\)\)','return Ok\(\(\)\)','self\.refresh\(\)\?') 'Startup cache path'
if($startup -match 'self\.apply_inspection\('){throw 'Cached candidate must retain the last full timestamp'}
$candidate=[regex]::Match($core,'(?ms)^fn accept_startup_candidate<.*?(?=^fn )')
if(!$candidate.Success){throw 'Missing startup decision seam'}
Ordered $candidate.Value @('let proof=candidate\?','let signal=quick\(\)\.ok\(\)\.flatten\(\)\?','if !matches\(&proof,&signal\)','let observed=observe\(&proof\)\?') 'Startup seam'
$manual=Method $core 'verify_protection'
if((Count $manual 'self\.refresh\s*\(') -ne 1){throw 'Manual verification must read fresh policy'}
$refresh=Method $core 'refresh'
Ordered $refresh @('self\.clear_durable\(\)\?','platform::inspect\(','self\.apply_inspection\(','self\.persist_current_proof\(') 'Full operation'
$clear=Method $core 'clear_durable'
if($clear -notmatch 'protection_cache::invalidate\(&self\.root\)' -or $clear -notmatch 'self\.invalidate_session_only\(' -or $clear -notmatch 'return Err\('){throw 'Durable revocation must fail closed'}
$prepare=Method $core 'prepare_protection_mutation'
Ordered $prepare @('self\.invalidate_session_only\(','self\.clear_durable\(') 'Mutation guard'
foreach($pair in @(@('setup','setup'),@('adopt_from_window','adopt'))){
  $s=Method $core $pair[0];$action='platform::'+$pair[1]+'\('
  if((Count $s $action) -ne 1){throw "Missing or duplicated mutation $($pair[0])"}
  Ordered $s @('self\.prepare_protection_mutation\(\)\?',$action,'self\.persist_current_proof\(') $pair[0]
}
$cold=Method $core 'connect_with_session_verdict'
if((Count $cold 'platform::validate_inventory\s*\(') -ne 1 -or $cold.IndexOf('platform::validate_inventory(') -gt $cold.IndexOf('Gateway::start(')){throw 'Identity gate must precede starting the gateway'}
$tickBody=Method $core 'tick'
Ordered $tickBody @('self\.plan_gateway_health\(','job\.run\(','self\.accept_gateway_health\(') 'Synchronous watchdog seam'
$health=Method $core 'plan_gateway_health_if'
Ordered $health @('g\.liveness\(','g\.route_generation\(','GatewayLiveness::Missing\|GatewayLiveness::Conflict\|GatewayLiveness::Exited','self\.hard_stop\(','now>=r\.until','self\.hard_stop\(RECOVERY_EXPIRED\)','self\.require_session_verdict\(','self\.route_hint\(','if !worker_available','r\.attempted\(','self\.gateway\.as_ref\(\)\?\.health_ticket\(') 'Gateway liveness, permit, bounded retry'
$healthJob=[regex]::Match($core,'(?ms)^impl HealthJob\s*\{.*?^\}')
if(!$healthJob.Success -or $healthJob.Value -notmatch 'self\.ticket\.probe_health\(self\.host\)'){throw 'Worker must execute only the non-owning health ticket'}
$accept=Method $core 'accept_gateway_health'
Ordered $accept @('self\.relevant_probe\(key,fatal\)','g\.route_generation\(','g\.liveness\(','GatewayLiveness::Missing\|GatewayLiveness::Conflict\|GatewayLiveness::Exited','self\.hard_stop\(','if fatal','live!=GatewayLiveness::Owned\|\|route!=key.route','self\.transient\(','self\.handle_health\(') 'Heap-independent health result and ownership gate'
if($gateway -notmatch 'finish_probe\(result,self\.liveness\(\)\)' -or $gateway -notmatch 'connector\.connect\(host,tracked\)' -or $gateway -notmatch 'HEAD / HTTP/1\.1'){throw 'Tunnel, TLS and final owner confirmation are required'}
$launch=Method $core 'launch'
Ordered $launch @('if self\.state\.recovering','self\.require_session_verdict\(','self\.inspection\.ready\(t\)','self\.launch_once\(') 'Launch while disconnected/recovering gate'
# No in-session policy scheduler, pending targeted work or time-based permit expiration.
$noSchedule='SmartCheckAction|SMART_SIGNAL_INTERVAL|SMART_INVENTORY_INTERVAL|plan_smart_check|run_scheduled_full|prepare_targeted|finish_targeted|accept_policy_stamp|accept_inventory_signal|accept_signal_match|full_due\(|due_instant|pending_target|last_signal_probe|last_inventory_probe'
if($core -match $noSchedule){throw 'In-session firewall scheduler or expiry gate is still present'}
$permit=Method $core 'require_session_verdict'
if($permit -match 'protection_cache::now\(|next_full_at\(|Instant::now\(' -or $permit -notmatch 'session_inspection_usable' -or $permit -notmatch 'protection_verdict_stale'){throw 'Process-local permit must ignore startup receipt expiry while preserving invalidation'}
$rebased=[regex]::Match($cache,'(?ms)^pub\(crate\) fn record_rebased\(.*?^\}')
if(!$rebased.Success){throw 'Missing durable rebind'}
Ordered $rebased.Value @('current\.targeted_key\.as_deref\(\)!=Some\(key\)','valid_at\(proof\.interval,old\.checked_at,old\.observed_at,at\)','read_data\(root\)\?\.as_ref\(\)!=Some\(old\)','let mut revised=old\.clone\(\)','revised\.observed_at=at','write_data\(root,&revised\)') 'Current matching receipt, anchored expiry'
if($rebased.Value -match '\.checked_at\s*='){throw 'Durable targeted rebind must preserve original full age'}
$monitor=Method $tauri 'monitor'
$get=Method $tauri 'get'
if($get -match 'plan_smart_check|run_scheduled_full|accept_policy_stamp|quick_signal|quick_policy_stamp|targeted_match|\.refresh\s*\(|\.verify_protection\s*\('){throw 'UI status polling must not read policy'}
Ordered $monitor @('sync_channel::<.*HealthJob>\(1\)','for job in recv','worker\.pending_disconnect\.load','let \(key,result\)=job\.run\(\)','worker\.core\.lock\(\)','worker\.pending_disconnect\.load','c\.accept_gateway_health\(','health\.pending_disconnect\.load','c\.plan_gateway_health_if\(!occupied\.load','send\.send\(job\)') 'Independent cancellable health worker'
if($tauri -match 'SmartCheckAction|smart_background|run_background|run_signal_check|plan_smart_check|run_scheduled_full|accept_policy_stamp|quick_signal\(|quick_policy_stamp\(|targeted_match\('){throw 'Unexpected background protection check or hint in Tauri'}
if($monitor -match $deep -or $monitor -match '\.verify_protection\('){throw 'Health/tooltip monitor must not touch the firewall'}
$initial=[regex]::Match($tauri,'(?ms)^fn initialize_and_launch\([^\r\n]*\{\r?\n(.*?)^\}')
if(!$initial.Success -or (Count $initial.Value '\.initialize_protection\s*\(') -ne 1 -or $initial.Value.IndexOf('.initialize_protection(') -gt $initial.Value.IndexOf('.launch_app_id(')){throw 'Normal and cold shortcut startup must use shared initialization'}
if((Count $tauri 'run_wait\(\|controller\|start_primary\(controller,initial,normal_start,') -ne 1){throw 'Expected one production primary startup dispatch'}
$primary=[regex]::Match($tauri,'(?ms)^fn start_primary\([^\r\n]*\{\r?\n(.*?)^\}')
if(!$primary.Success){throw 'Missing primary startup gate'}
Ordered $primary.Value @('let shortcut=initial\.is_some\(\)','initialize_and_launch\(c,initial\)\?','normal_start && !shortcut && may_connect\(\)','c\.auto_connect_on_startup_once\(\)\?') 'Auto-connect only once after successful normal primary startup'
$auto=Method $core 'auto_connect_on_startup_once'
Ordered $auto @('std::mem::replace\(&mut self\.startup_connect_consumed,true\)','!self\.state\.auto_connect','!self\.startup_inspection_attempted','self\.require_registry\(\)\?','self\.connect\(\)') 'Opt-in primary startup uses ordinary connect gate'
$cleanup=[regex]::Match($tauri,'(?ms)if args\.as_slice\(\)==\["--remove-own-protection"\]\{.*?platform::cleanup\(\)')
if(!$cleanup.Success){throw 'Missing cleanup entrypoint'}
Ordered $cleanup.Value @('acquire_protection_process_lock\(','protection_cache::invalidate\(&root\)\.is_err\(','std::process::exit\(1\)','platform::cleanup\(') 'Cleanup CLI'
# Setup/adopt platform helpers must still run their full post-mutation inspection.
foreach($mode in 'setup','adopt'){
  $pattern='(?ms)^pub fn '+$mode+'\(.*?(?=^pub fn |^fn |\z)'
  $m=[regex]::Match($platform,$pattern)
  if(!$m.Success -or $m.Value -notmatch 'elevation\(' -or $m.Value -notmatch 'inspect\(' -or $m.Value.IndexOf('elevation(') -gt $m.Value.IndexOf('inspect(')){throw "Post-mutation verification missing for $mode"}
}
$interval=Method $core 'set_protection_check_interval'
Ordered $interval @('interval==CheckInterval::Startup','self\.clear_durable\(\)\?','protection_cache::save_interval\(','self\.check_interval=interval') 'Interval changes'
if($interval -match 'self\.persist_current_proof\(|protection_cache::save\('){throw 'Interval change must not rewrite full proof or roll back observed clock'}
# Format/clock restrictions are behavior-tested in Rust DPAPI fixtures.
if($cache -notmatch 'interval\.seconds\(\)\?' -or $cache -notmatch 'observed\s*>=\s*checked' -or $cache -notmatch 'at\s*>=\s*observed' -or $cache -notmatch 'at\s*<\s*end'){throw 'Cache must reject expired/rollback/startup mode'}
'PASS: startup candidate/targeted/full fallback, unchanged full timestamps and durable rebind, manual/mutation revocation, guarded identity-only launch with no auto retry, no in-session firewall work or permit expiry, and independent owner-verified TLS watchdog. Static source check only.'
