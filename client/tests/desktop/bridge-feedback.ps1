$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../../src/v1/desktop/gui.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
$f=$ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -eq PreflightReport
Invoke-Expression $f.Extent.Text
$v=@{topology=@{candidates=@();probe=@{elevated=$true;hyperv='queried';external_switches=1;management_adapters=1;associations=@(@{reason='host-adapter-not-unique';host_indices=@();physical_indices=@(6)})};rejected=@(@{name='vEthernet (Bridge)';index=22;reason='synthetic association failure'},@{name='tun0';index=30;reason='no external association'});warnings=@()}}
$r=PreflightReport $v 'preflight_admin'
if($r -notlike '*已返回*' -or $r -notlike '*管理員：是*' -or $r -notlike '*ifIndex 22*' -or $r -notlike '*host-adapter-not-unique*' -or $r -like '*可用橋接權限檢查*'){throw 'elevated rejection loops instead of explaining'}
$v.topology.probe.elevated=$false;$v.topology.probe.hyperv='failed'
if((PreflightReport $v 'preflight') -notlike '*非管理員查詢失敗*'){throw 'initial denied lookup lost actionable distinction'}
$v.topology.probe.hyperv='unavailable'
if((PreflightReport $v 'preflight_admin') -notlike '*重複提升不會*'){throw 'missing module mistaken for permission'}
'GUI feedback: elevated rejection, initial denied query, missing module distinguished; per-interface and association evidence visible'
