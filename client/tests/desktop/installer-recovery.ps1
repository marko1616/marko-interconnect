# Controlled model of native SCM; run production journal logic under an isolated test root.
param([Parameter(Mandatory=$true)][string]$TestRoot)
$ErrorActionPreference='Stop'
if(Test-Path -LiteralPath $TestRoot){throw 'test root must be new'}
[IO.Directory]::CreateDirectory((Join-Path $TestRoot 'private'))|Out-Null
[IO.Directory]::CreateDirectory((Join-Path $TestRoot 'bin'))|Out-Null
[IO.Directory]::CreateDirectory((Join-Path $TestRoot 'public'))|Out-Null
$global:MarkoTestRoot=$TestRoot
$global:services=@{}
foreach($n in @('MarkoV1Forward','MarkoV1WireGuard')){$global:services[$n]=[pscustomobject]@{Name=$n;PathName='"C:\old\client.exe" legacy-mode';DisplayName=$n;StartName='LocalSystem';StartMode='Manual';State='Running'}}
function Get-CimInstance{param($ClassName,$Filter) $n=$Filter.Split("'")[1];return $global:services[$n]}
function Stop-Service{param($Name,$ErrorAction) $global:services[$Name].State='Stopped'}
function Get-Service{param($Name) $v=[pscustomobject]@{};$v|Add-Member ScriptMethod WaitForStatus {param($state,$timeout)};return $v}
function Start-Service{param($Name) $global:services[$Name].State='Running'}
function Invoke-CimMethod{param($InputObject,$MethodName,$Arguments) $InputObject.PathName=$Arguments.PathName;$InputObject.DisplayName=$Arguments.DisplayName;$InputObject.StartMode=$Arguments.StartMode;return @{ReturnValue=0}}
function MockSC {param($action,$name,$value) $global:LASTEXITCODE=0;switch($action){'sdshow'{'D:(A;;GA;;;SY)'};'delete'{$global:services.Remove($name)};default {}}}
$src=Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../src/v1/desktop/install-transaction.ps1') -Raw
$src=$src.Replace('$p=[Console]::In.ReadToEnd()|ConvertFrom-Json','$p=$global:request')
$src=$src.Replace('$root=Join-Path ([Environment]::GetFolderPath(''CommonApplicationData'')) ''MarkoDesktop''','$root=$global:MarkoTestRoot')
$src=$src.Replace('$sc=Join-Path ([Environment]::GetFolderPath(''System'')) ''sc.exe''','$sc=''MockSC''')
$code=[scriptblock]::Create($src)
$binary=Join-Path $TestRoot 'bin/marko-interconnect-dispatcher-client.exe'
[IO.File]::WriteAllText($binary,'previous-image');[IO.File]::WriteAllText((Join-Path $TestRoot 'private/config.json'),'previous-encrypted-config')
$global:request=@{op='snapshot'};& $code|Out-Null
[IO.File]::WriteAllText($binary,'failed-candidate')
$global:services['MarkoManager']=[pscustomobject]@{Name='MarkoManager';State='Running';PathName=('"'+$binary+'" v1-manager-service')}
$global:request=@{op='restore'};& $code|Out-Null
if([IO.File]::ReadAllText($binary) -ne 'previous-image'){throw 'old image not restored'}
if($global:services.ContainsKey('MarkoManager')){throw 'new own registration not removed'}
foreach($n in @('MarkoV1Forward','MarkoV1WireGuard')){if($global:services[$n].State -ne 'Running' -or $global:services[$n].PathName -ne '"C:\old\client.exe" legacy-mode'){throw 'old SCM configuration/state not restored'}}
$global:request=@{op='snapshot'};& $code|Out-Null
$global:services['MarkoManager']=[pscustomobject]@{Name='MarkoManager';State='Stopped';PathName='C:\foreign.exe'}
$global:request=@{op='restore'};$denied=$false;try{& $code|Out-Null}catch{$denied=$true}
if(-not $denied -or -not $global:services.ContainsKey('MarkoManager')){throw 'foreign replacement was deleted'}
if($global:services['MarkoV1Forward'].State -ne 'Running'){throw 'foreign conflict stopped existing forward'}
'production journal model: failed candidate restored; prior workers restarted; foreign replacement retained'
