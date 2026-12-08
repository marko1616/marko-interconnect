# Exercise the actual production writer and timer callback without WinForms.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../../src/v1/desktop/gui.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
foreach($name in @('WriteGuiInput','TaskError','WaitState','EndTask','PreflightReport')){
 $f=$ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -eq $name
 Invoke-Expression $f.Extent.Text
}
foreach($bom in @($false,$true)){
 foreach($auto in @($false,$true)){
  $ms=New-Object IO.MemoryStream;$enc=New-Object Text.UTF8Encoding($bom)
  $w=New-Object IO.StreamWriter($ms,$enc,1024,$true);$w.AutoFlush=$auto
  WriteGuiInput $w @{synthetic='香港'}
  $bytes=$ms.ToArray();$text=[Text.Encoding]::UTF8.GetString($bytes)
  $json=$text.TrimStart([char]0xFEFF)|ConvertFrom-Json
  if($json.synthetic -ne '香港' -or $text.EndsWith([string][char]0xFEFF)){throw 'writer corrupted Unicode or appended BOM'}
  if(-not $bom -and $bytes[0] -eq 0xEF){throw 'unexpected BOM'}
 }
}
$node=$ast.FindAll({param($x) $x -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $x.Member.Value -eq 'Add_Tick'},$true)[0]
$tick=Invoke-Expression $node.Arguments[0].Extent.Text
function ShowError($m){$script:pollPaused=$true;$script:lastError=$m}
function Disposable(){ $o=[pscustomobject]@{HasExited=$true;Id=123;disposed=$false};$o|Add-Member ScriptMethod Dispose {$this.disposed=$true};return $o }
$bridgeProbe=@{Enabled=$true}
$form=@{UseWaitCursor=$true};$cancel=@{Enabled=$true};$rescan=@{Enabled=$false};$retry=@{Enabled=$false};$next=@{Enabled=$true};$network=@{Text='啟動唯讀背景工作 · 0/90 秒'}
$detail=@{Text='';ForeColor=$null};$mode=@{SelectedIndex=0};$base=@{Visible=$true}
$uplink=[pscustomobject]@{Items=(New-Object 'Collections.Generic.List[object]');SelectedIndex=-1;SelectedItem='fixture WLAN'}
function Reply($value){
 $p=Disposable
 $script:job=@{action='preflight';kind='preflight';process=$p;contain=$null;progress=@{Stage='啟動唯讀背景工作';Errors=''};stdout=[Threading.Tasks.Task]::FromResult([string]$value);clock=[Diagnostics.Stopwatch]::StartNew();exitedAt=$null;limit=90}
 & $tick
 if($script:job -or -not $p.disposed -or $form.UseWaitCursor){throw 'fast completion retained active job'}
}
Reply '{"ok":false,"error":"GUI -> worker stdin: JSON encoding failure"}'
if($network.Text -like '*0/90*' -or $network.Text -notlike '*失敗*' -or $next.Enabled -or -not $retry.Enabled -or $script:lastError -notlike '*stdin*'){throw 'quick failure retained running label or lost boundary'}
Reply '{"ok":true,"value":{"installed":false,"active_capture":true,"topology":{"candidates":[{"name":"WLAN","carrier":["WLAN"]}],"adapters":[]}}}'
if($network.Text -notlike '*完成*' -or -not $next.Enabled){throw 'normal retry did not reach ready state'}
Reply 'broken non-JSON response'
if($network.Text -notlike '*失敗*' -or $script:lastError -notlike '*worker -> GUI stdout*' -or $script:lastError -like '*broken non-JSON*'){throw 'reply failure not safely attributed'}
'production single-writer: BOM/no-BOM, AutoFlush, Unicode; actual timer callback: quick failure clears running, successful retry, malformed response boundary passed (mock controls)'
