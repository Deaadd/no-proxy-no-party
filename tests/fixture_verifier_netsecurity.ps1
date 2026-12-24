# Run only under Windows PowerShell 5.1. No firewall cmdlet is invoked.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1){throw 'Use Windows PowerShell 5.1'}
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\crates\core\src\platform.ps1'),[ref]$tokens,[ref]$errors)
$list=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-Pairs'},$true))
if($errors.Count -or $list.Count -ne 1){throw 'Unexpected validator source'}
$src=$list[0].Extent.Text
if($src -match '(?i)Get-NetFirewall|New-NetFirewall|Remove-NetFirewall|Invoke-|Start-Process|AddCommand'){throw 'Unexpected firewall action in scheduler'}
. ([scriptblock]::Create($src))
function Test-Rule{
  param($r,$path,$package,$store,$group,$addresses)
  $ErrorActionPreference='Stop'
  # The module must already be loaded before touching Get-Command (prevents old lazy-load race).
  if(!(Get-Module -Name NetSecurity)){throw 'NetSecurity not preloaded'}
  foreach($name in 'Get-NetFirewallApplicationFilter','Get-NetFirewallAddressFilter','Get-NetFirewallPortFilter','Get-NetFirewallServiceFilter','Get-NetFirewallInterfaceTypeFilter','Get-NetFirewallInterfaceFilter','Get-NetFirewallSecurityFilter'){
    $cmd=Get-Command -Name $name -ErrorAction Stop
    if($cmd.ModuleName -ne 'NetSecurity' -or !$cmd.Parameters.ContainsKey('AssociatedNetFirewallRule') -or !$cmd.Parameters.ContainsKey('PolicyStore')){throw 'Wrong cmdlet metadata'}
  }
  return $true
}
$items=@(1..4|ForEach-Object{@{path="fixture$_.exe";pkg='';PersistentStore=@{};ActiveStore=@{}}})
$Mode='fixture'
$script:verifiedTotal=0
foreach($trial in 1..10){
  if(!(Test-Pairs $items)){throw "Module startup failed: trial=$trial code=$script:storeCode reason=$script:verifyReason"}
}
[Console]::WriteLine('PASS: 10 fresh pools x 4 worker jobs; preloaded NetSecurity, all seven cmdlet associations. Metadata only; firewall not queried or changed.')
exit 0
