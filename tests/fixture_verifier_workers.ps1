# Only the actual bounded scheduler is loaded; its validator is replaced with
# a synthetic function. No NetSecurity cmdlet or live policy is invoked.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'),[ref]$tokens,[ref]$errors)
$list=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-Pairs'},$true))
if($errors.Count -or $list.Count -ne 1){throw 'Unexpected validator source'}
$src=$list[0].Extent.Text
if($src -match '(?i)Get-NetFirewall|New-NetFirewall|Remove-NetFirewall|Invoke-|Start-Process|AddCommand'){throw 'Unexpected live action in worker fixture'}
. ([scriptblock]::Create($src))
function Measure-RuleEvidence {return ('a'*64)}
function Test-Rule {
  param($r,$path,$package,$store,$group,$addresses)
  if($script:collectEvidence){$script:rowEvidence=Measure-RuleEvidence}
  if($r.throw){throw 'provider exception'}
  if($r.denied){Write-Error -ErrorId 'Windows System Error 0x80070005' -Category PermissionDenied -Message 'Synthetic access denied' -ErrorAction Stop}
  if($r.badCount){$script:ruleReason='filter_count';return $false}
  return ($r.path -eq $path -and $r.store -eq $store -and $r.valid)
}
$items=@(1..28|ForEach-Object{@{path="app$_.exe";pkg='';PersistentStore=@{path="app$_.exe";store='PersistentStore';valid=$true};ActiveStore=@{path="app$_.exe";store='ActiveStore';valid=$true}}})
$Mode='inspect';$script:verifiedTotal=28;$script:verifiedDone=0
$ctx=@{rows=[Collections.Generic.List[string]]::new()}
if(!(Test-Pairs $items $ctx) -or $script:verifiedDone -ne 28 -or $ctx.rows.Count -ne 56){throw '28 complete pairs and 56 bound receipts not confirmed'}
if($ctx.pool){$ctx.pool.Dispose()}
$items[-1].ActiveStore.valid=$false;$script:verifiedDone=0
if((Test-Pairs $items) -or $script:storeCode -ne 25 -or $script:verifyStore -ne 'ActiveStore' -or $script:verifyReason -ne 'mismatch' -or $script:verifiedDone -ge 28){throw 'Misreported late ActiveStore failure'}
$items[0].PersistentStore.throw=$true;$script:verifiedDone=0
if((Test-Pairs $items) -or $script:storeCode -ne 29 -or $script:verifyStore -ne 'PersistentStore' -or $script:verifyReason -ne 'query_failed' -or $script:verifiedDone -ge 28){throw 'Unexpected success after provider error'}
$items[-1].ActiveStore.valid=$true;$items[0].PersistentStore.throw=$false;$items[0].PersistentStore.denied=$true
if((Test-Pairs $items) -or $script:storeCode -ne 26 -or $script:verifyReason -ne 'access'){throw 'Access failure lost'}
$items[0].PersistentStore.denied=$false;$items[0].PersistentStore.badCount=$true
if((Test-Pairs $items) -or $script:storeCode -ne 24 -or $script:verifyReason -ne 'filter_count'){throw 'Filter count misreported'}
$items[0].PersistentStore.badCount=$false
$ctx=@{};$Mode='fixture'
if(!(Test-Pairs @($items[0..13]) $ctx) -or !$ctx.pool){throw 'First target did not retain operation pool'}
$pool=$ctx.pool
if(!(Test-Pairs @($items[14..27]) $ctx) -or ![Object]::ReferenceEquals($pool,$ctx.pool)){throw 'Second target rebuilt operation pool'}
$items[0].ActiveStore.valid=$false
if((Test-Pairs @($items[0..13]) $ctx) -or $ctx.pool){throw 'Failed pool must not be reused'}
'PASS: 28 real scheduler jobs, completion-based progress, mismatched rule, provider/access failure, invalid filter cardinality. Synthetic inputs only.'
