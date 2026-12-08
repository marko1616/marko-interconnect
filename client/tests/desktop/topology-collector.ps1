# Runs the production read-only collector with synthetic native API results.
$ErrorActionPreference='Stop'
function Get-NetAdapter {param([switch]$Physical,[switch]$IncludeHidden)
 $a=@(
 [pscustomobject]@{Name='WLAN';ifIndex=4;InterfaceGuid=[guid]'00000000-0000-0000-0000-000000000004';Status='Up';MacAddress='00-11-22-33-44-55';HardwareInterface=$true;InterfaceDescription='Physical WLAN'},
 [pscustomobject]@{Name='vEthernet (Bridge)';ifIndex=9;InterfaceGuid=[guid]'00000000-0000-0000-0000-000000000009';Status='Up';MacAddress='66:11:22:33:44:55';HardwareInterface=$false;InterfaceDescription='Hyper-V Ethernet'},
 [pscustomobject]@{Name='hidden-no-mac';ifIndex=88;InterfaceGuid=[guid]'00000000-0000-0000-0000-000000000088';Status='Down';MacAddress=$null;HardwareInterface=$false;InterfaceDescription='Hidden no MAC'},
 [pscustomobject]@{Name='tun0';ifIndex=20;InterfaceGuid=[guid]'00000000-0000-0000-0000-000000000020';Status='Up';MacAddress='88-11-22-33-44-55';HardwareInterface=$false;InterfaceDescription='Wintun'})
 if($Physical){return @($a|Where-Object HardwareInterface)};return $a
}
function Get-VMSwitch {param($SwitchType) if($global:MarkoFixtureDenied){throw 'Access denied to Hyper-V'};if($global:MarkoFixtureInternal){return @()};[pscustomobject]@{Id='bridge-id';NetAdapterInterfaceDescription='Physical WLAN';NetAdapterInterfaceDescriptions=@('Physical WLAN')}}
function Get-VMNetworkAdapter {param([switch]$ManagementOS) [pscustomobject]@{SwitchId='bridge-id';MacAddress='661122334455'}}
$global:addressCalls=0;$global:routeCalls=0
function Get-NetIPAddress {param($ErrorAction)
 $global:addressCalls++
 foreach($i in @(9,20)){foreach($f in @('IPv4','IPv6')){[pscustomobject]@{InterfaceIndex=$i;AddressFamily=$f;AddressState='Preferred';IPAddress=$(if($f -eq 'IPv6'){'2001:db8::9'}else{'192.0.2.9'});InterfaceAlias='mock'}}}
}
function Get-NetRoute {param($ErrorAction)
 $global:routeCalls++
 foreach($i in @(9,20)){foreach($p in @('0.0.0.0/0','::/0')){[pscustomobject]@{InterfaceIndex=$i;DestinationPrefix=$p;NextHop=$(if($p -eq '::/0'){'fe80::1'}else{'192.0.2.1'});State='Alive'}}}
}
$p=Join-Path $PSScriptRoot '../../capture/cmd/marko-capture/topology.ps1'
$r=(& $p)|ConvertFrom-Json
$bridge=@($r.adapters|Where-Object name -eq 'vEthernet (Bridge)')[0]
if(-not $bridge.external -or -not $bridge.management_os -or $bridge.members[0] -ne 4 -or -not $bridge.ipv6){throw 'external management host not associated'}
$tun=@($r.adapters|Where-Object name -eq 'tun0')[0];if($tun.external -or $tun.physical){throw 'tunnel accepted as uplink'}
$global:MarkoFixtureInternal=$true;$r=(& $p)|ConvertFrom-Json
if(@($r.adapters|Where-Object external).Count){throw 'internal switch accepted'}
'production topology collector: external WLAN bridge / tun0 / internal switch passed (mock native APIs)'

$global:MarkoFixtureInternal=$false;$global:MarkoFixtureDenied=$true;$r=(& $p)|ConvertFrom-Json
if(@($r.adapters|Where-Object external).Count -or $r.warnings[0] -notlike '*Access denied*'){throw 'permission denial guessed bridge or lost reason'}
$global:MarkoFixtureDenied=$false;$r=(& $p)|ConvertFrom-Json
if(@($r.adapters|Where-Object external).Count -ne 1){throw 'permission recovery did not restore association'}
'permission denial / restored privileged read: preserved reason, no guessed bridge, recovery passed (mock native APIs)'

if($global:addressCalls -ne 4 -or $global:routeCalls -ne 4){throw 'CIM inventory was not batched once per scan'}

if($r.probe.hyperv -ne 'queried' -or $r.probe.associations[0].reason -ne 'verified'){throw 'lost successful native association evidence'}
'null hidden MAC / colon host MAC: no collector abort, verified association retained'
