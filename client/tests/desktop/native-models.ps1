# Build/test host only. Executes the production platform-neutral C# methods, not WinForms/WMI.
$ErrorActionPreference='Stop'
$root=Resolve-Path "$PSScriptRoot/../../windows-desktop"
$code=(@('InventoryModel.cs','WorkerPolicy.cs','PortableLayout.cs')|%{[IO.File]::ReadAllText((Join-Path $root $_))}) -join "`n"
# Each source has its own using declarations: compile as separate syntax trees via Add-Type files.
Add-Type -Path @("$root/InventoryModel.cs","$root/WorkerPolicy.cs","$root/PortableLayout.cs","$root/WireText.cs")
function A($index,$component,$physical,$v4,$v6,$lower){$a=[MarkoDesktop.AdapterEvidence]::new();$a.Index=$index;$a.Name="adapter-$index";$a.Guid=[guid]::NewGuid().ToString();$a.Component=$component;$a.InterfaceType=6;$a.Up=$true;$a.Physical=$physical;$a.IPv4=$v4;$a.IPv6=$v6;$a.Lower=[uint32[]]$lower;return $a}
$checks=0
function Check($condition,$why){if(-not $condition){throw $why};$script:checks++}
$physical=A 6 '' $true $false $false @();$bridge=A 12 'ms_bridge' $false $false $false @(6);$hostnic=A 22 'vms_mp' $false $true $true @(12);$tun=A 55 '' $false $false $true @();$tun.InterfaceType=53;$unknown=A 26 'unknown' $false $true $true @();$unknown.Lower=@(6)
$all=[MarkoDesktop.AdapterEvidence[]]@($physical,$bridge,$hostnic,$tun,$unknown)
Check ([MarkoDesktop.InventoryModel]::AutomaticSelection($all) -eq 22) '22 only usable: must auto select'
Check ([MarkoDesktop.InventoryModel]::Choices($all).Count -eq 1) 'tun/unknown/default route do not prove identity'
$bridge.IPv4=$true
Check ($null -eq [MarkoDesktop.InventoryModel]::AutomaticSelection($all)) 'two choices: no arbitrary tie break'
Check ([MarkoDesktop.InventoryModel]::Choices($all).Count -eq 2) 'both trusted candidates visible'
$hostnic.Name='renamed';$bridge.Name='tun0-display-only'
Check ([MarkoDesktop.InventoryModel]::Choices($all).Count -eq 2) 'name is not identity'
$hostnic.Lower=@();Check (-not [MarkoDesktop.InventoryModel]::Associate($hostnic,$all).Verified) 'MAC/name/routes without graph cannot prove relationship'
$hostnic.Lower=@(12);$bridge.Lower=@(22);Check (-not [MarkoDesktop.InventoryModel]::Associate($hostnic,$all).Verified) 'cycle'
$bridge.Lower=@(6);$physical.Up=$false;Check (-not [MarkoDesktop.InventoryModel]::Associate($hostnic,$all).Verified) 'physical down'
$physical.Up=$true;$hostnic.Lower=@(999);Check (-not [MarkoDesktop.InventoryModel]::Associate($hostnic,$all).Verified) 'missing member'
$hostnic.Lower=@(55);Check (-not [MarkoDesktop.InventoryModel]::Associate($hostnic,$all).Verified) 'tunnel lower layer'
$hostnic.Lower=@(12);$bridge.Guid=$hostnic.Guid;Check (-not [MarkoDesktop.InventoryModel]::Associate($hostnic,$all).Verified) 'duplicated GUID'
# Exact reported shape: 22 lacks a lower member; 6/12 no L3; 55/88 are tunnels.
$physical.Up=$true;$bridge.Guid=[guid]::NewGuid().ToString();$bridge.IPv4=$false
$hostnic.Lower=@(999);$hostnic.Name='vEthernet (Bridge)';$bridge.Name='network bridge'
$wg=A 88 '' $false $false $true @();$wg.InterfaceType=53
$all=[MarkoDesktop.AdapterEvidence[]]@($physical,$bridge,$hostnic,$tun,$unknown,$wg)
Check ([MarkoDesktop.InventoryModel]::Associate($hostnic,$all).Reason -eq 'stack-member-missing') 'reported reason preserved'
Check ([MarkoDesktop.InventoryModel]::ManualCandidate($hostnic,$all)) '22 must be manually selectable'
Check ([MarkoDesktop.InventoryModel]::Choices($all).Count -eq 1) 'only host-vNIC22 selectable'
Check ($null -eq [MarkoDesktop.InventoryModel]::AutomaticSelection($all)) 'not automatically confirmed even when sole manual candidate'
$hostnic.Lower=@(999,55);Check (-not [MarkoDesktop.InventoryModel]::ManualCandidate($hostnic,$all)) 'missing member must not hide known tunnel member'
$hostnic.Lower=@(999);$hostnic.Component='unknown';Check (-not [MarkoDesktop.InventoryModel]::ManualCandidate($hostnic,$all)) 'not all virtual default routes are eligible'
$hostnic.Component='vms_mp';$hostnic.IPv4=$false;$hostnic.IPv6=$false;Check (-not [MarkoDesktop.InventoryModel]::ManualCandidate($hostnic,$all)) 'L3 unavailable remains unselectable'
# WorkerPolicy internal: reflection invokes the exact compiled production implementation.
$type=[MarkoDesktop.InventoryModel].Assembly.GetType('MarkoDesktop.WorkerPolicy');$state=$type.GetMethod('State')
foreach($case in @(@(0,90,$false,$false,0,'running'),@(1,90,$true,$true,0,'ready'),@(2,90,$true,$false,1,'draining'),@(3,90,$true,$false,2,'eof-timeout'),@(90,90,$false,$false,0,'timeout'))){$v=$state.Invoke($null,[object[]]@([double]$case[0],[double]$case[1],[bool]$case[2],[bool]$case[3],[double]$case[4]));Check ($v -eq $case[5]) "worker $($case[5])"}
$exe='/tmp/package-A/Marko.exe';$before=[MarkoDesktop.PortableLayout]::Data($exe,'draft.json');Push-Location /;try{Check ([MarkoDesktop.PortableLayout]::Data($exe,'draft.json') -eq $before) 'cwd must not affect data'}finally{Pop-Location}
Check ([MarkoDesktop.PortableLayout]::Data('/tmp/package-B/Marko.exe','draft.json') -ne $before) 'different copies isolated'
Check ([MarkoDesktop.PortableLayout]::PreferenceBase('marko://connect?token=synthetic') -eq '') 'connection-string secrets not preferences'
Check ([MarkoDesktop.PortableLayout]::PreferenceBase('https://example.invalid/?token=synthetic') -eq '') 'query not preferences'
Check ([MarkoDesktop.PortableLayout]::PreferenceBase('https://example.invalid/api') -eq 'https://example.invalid/api') 'safe base survives move'
$raw='{"name":"橋接 😀"}'
$wire=[MarkoDesktop.WireText]::Ascii($raw)
Check (($wire.ToCharArray()|Where-Object{[int]$_ -gt 127}).Count -eq 0) 'wire is codepage-independent ASCII'
Check (($wire|ConvertFrom-Json).name -eq ($raw|ConvertFrom-Json).name) 'surrogate pairs and bridge name survive JSON roundtrip'
Write-Output "Native production models: $checks checks passed; no Windows WMI/UI/DPAPI/SCM executed"
