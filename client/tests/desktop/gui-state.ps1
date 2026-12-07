# Execute actual presentation functions with in-memory controls. Not a WinForms runtime test.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../../src/v1/desktop/gui.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'GUI script parse failed'}
foreach($name in @('MemberText','Prefs','Dashboard')){
 $f=$ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -eq $name
 Invoke-Expression $f.Extent.Text
}
function C {return [pscustomobject]@{Text='';Visible=$true;Enabled=$false;SelectedIndex=0;SelectedItem='blacklist-full';Items=(New-Object 'Collections.Generic.List[object]')}}
foreach($n in @('title','summary','profile','mode','uplink','enable','forward','wg','allStop','apply','group','member','settings','next','base','token','baseLabel','tokenLabel','detail')){Set-Variable -Name $n -Value (C)}
$script:preflight=@{topology=@{candidates=@(@{name='vEthernet (Bridge)'})}}
$script:nodes='{"names":{"h":"香港-家寬","s":"新加坡-住宅"},"groups":{"proxy":{"selected":{"group":"hk"}},"hk":{"selected":{"node":"h"}}}}'|ConvertFrom-Json
if((MemberText (@{group='proxy'})) -notlike '*香港-家寬'){throw 'nested label lost display name'}
$p=Prefs;if($p.uplink -ne 'vEthernet (Bridge)' -or $p.mode -ne 'capture'){throw 'GUI forwarded a decorated label or wrong mode'}
$script:dirty=$false
Dashboard ([pscustomobject]@{forward='Running';wg='Running';wg_configured=$true;device='fixture';preferences=@{profile='blacklist-full';mode='capture';uplink='vEthernet (Bridge)'};forward_error=''})
if(-not $wg.Visible -or -not $script:wgRunning -or $base.Visible -or $token.Visible){throw 'shared-credential dashboard state wrong'}
Dashboard ([pscustomobject]@{forward='Stopped';wg='Running';wg_configured=$true;device='fixture';preferences=@{profile='blacklist-full';mode='capture';uplink='vEthernet (Bridge)'};forward_error='synthetic failure'})
if(-not $script:wgRunning -or $detail.Text -ne 'synthetic failure'){throw 'stopping forward hid WG or diagnostic'}
Dashboard ([pscustomobject]@{forward='Stopped';wg='Stopped';wg_configured=$false;device='fixture';preferences=@{profile='blacklist-full';mode='proxy';uplink='vEthernet (Bridge)'};forward_error=''})
if($wg.Visible){throw 'unconfigured WG not hidden'}
'production GUI functions: nested display names, fixed uplink values, shared credentials, independent WG and inline errors passed (model controls)'
