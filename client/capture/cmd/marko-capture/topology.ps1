$ErrorActionPreference='Stop'
$all=@(Get-NetAdapter -IncludeHidden)
$physical=@(Get-NetAdapter -Physical)
$links=@{}
$warnings=@()
$probe=@{elevated=$null;hyperv='unavailable';external_switches=0;management_adapters=0;associations=@()}
try {$probe.elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)} catch {}
function NormalizeMac($value){
 $v=([string]$value -replace '[-:]','').ToUpperInvariant()
 if($v -match '^[0-9A-F]{12}$' -and $v -ne '000000000000'){return $v};return ''
}
if((Get-Command Get-VMSwitch -ErrorAction SilentlyContinue) -and (Get-Command Get-VMNetworkAdapter -ErrorAction SilentlyContinue)){
 try {
  $switches=@(Get-VMSwitch -SwitchType External)
  $hostNics=@(Get-VMNetworkAdapter -ManagementOS)
  $probe.hyperv='queried';$probe.external_switches=$switches.Count;$probe.management_adapters=$hostNics.Count
  foreach($h in $hostNics){
   $switch=@($switches | Where-Object {$_.Id -eq $h.SwitchId})
   $mac=NormalizeMac $h.MacAddress
   # IncludeHidden can contain adapters with a null MAC. Never invoke a method on it.
   $n=@($all | Where-Object {$mac -ne '' -and (NormalizeMac $_.MacAddress) -eq $mac -and -not $_.HardwareInterface})
   $members=@()
   if($switch.Count -eq 1){$members=@($physical | Where-Object {$switch[0].NetAdapterInterfaceDescriptions -contains $_.InterfaceDescription -or $switch[0].NetAdapterInterfaceDescription -eq $_.InterfaceDescription})}
   $reason=if($switch.Count -ne 1){'external-switch-not-unique'}elseif(-not $mac){'management-mac-unavailable'}elseif($n.Count -ne 1){'host-adapter-not-unique'}elseif($members.Count -eq 0){'physical-member-not-found'}else{'verified'}
   $probe.associations+=@{reason=$reason;host_indices=@($n|ForEach-Object {[uint32]$_.ifIndex});physical_indices=@($members|ForEach-Object {[uint32]$_.ifIndex})}
   if($reason -eq 'verified'){$links[[string]$n[0].ifIndex]=@($members | ForEach-Object {[uint32]$_.ifIndex})}
  }
 } catch {$probe.hyperv='failed';$warnings+=('Hyper-V association: '+$_.Exception.Message)}
} else {$warnings+='Hyper-V management cmdlets are unavailable; elevation will not install missing modules.'}
# Snapshot once: avoid four CIM round trips for every hidden/tunnel adapter.
$addresses=@(Get-NetIPAddress -ErrorAction Stop)
$routes=@(Get-NetRoute -ErrorAction Stop)
$rows=@(foreach($a in $all){
 $i=$a.ifIndex
 $v4=@($addresses | Where-Object {$_.InterfaceIndex -eq $i -and $_.AddressFamily -eq 'IPv4' -and $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '169.254.*'}).Count -gt 0
 $v6=@($addresses | Where-Object {$_.InterfaceIndex -eq $i -and $_.AddressFamily -eq 'IPv6' -and $_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike 'fe80:*'}).Count -gt 0
 $v4=$v4 -and (@($routes | Where-Object {$_.InterfaceIndex -eq $i -and $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.NextHop -ne '0.0.0.0' -and $_.State -ne 'Dead'}).Count -gt 0)
 $v6=$v6 -and (@($routes | Where-Object {$_.InterfaceIndex -eq $i -and $_.DestinationPrefix -eq '::/0' -and $_.NextHop -ne '::' -and $_.State -ne 'Dead'}).Count -gt 0)
 $linked=$links.ContainsKey([string]$i)
 @{name=$a.Name;index=[uint32]$i;guid=$a.InterfaceGuid.ToString();up=($a.Status -eq 'Up');physical=($physical.ifIndex -contains $i);ipv4=$v4;ipv6=$v6;external=$linked;management_os=$linked;members=@(if($linked){$links[[string]$i]})}
})
$stale=@($all | Where-Object {$_.Name -like 'Interconn-*' -or $_.Name -like 'Marko-*' -or $_.Name -eq 'MarkoV1ForwardTun'} | ForEach-Object {$_.Name})
$collision=@($addresses | Where-Object {$_.IPAddress -like '172.31.255.*' -or $_.IPAddress -like 'fd7a:6d61:726b:ffff:*'} | ForEach-Object {$_.InterfaceAlias})
@{adapters=$rows;stale=$stale;collision=$collision;warnings=$warnings;probe=$probe}|ConvertTo-Json -Depth 6 -Compress
