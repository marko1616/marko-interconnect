# Production wait policy, independent of WinForms. Native job APIs remain Windows-only.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../../src/v1/desktop/gui.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
foreach($name in @('WaitState','EndTask','CancelProbe')){
 $f=$ast.FindAll({param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -eq $name
 Invoke-Expression $f.Extent.Text
}
foreach($case in @(@(0,90,$false,$false,0,'running'),@(89,90,$false,$false,0,'running'),@(90,90,$false,$false,0,'timeout'),@(3,90,$true,$false,1,'draining'),@(4,90,$true,$false,2,'eof-timeout'),@(2,90,$true,$true,0,'ready'))){
 if((WaitState $case[0] $case[1] $case[2] $case[3] $case[4]) -ne $case[5]){throw 'bad wait transition'}
}
function ShowError($m){$script:message=$m}
$form=@{UseWaitCursor=$true};$cancel=@{Enabled=$true};$rescan=@{Enabled=$false};$retry=@{Enabled=$false};$next=@{Enabled=$true};$network=@{Text=''}
function Disposable(){ $o=[pscustomobject]@{disposed=$false};$o|Add-Member ScriptMethod Dispose {$this.disposed=$true};return $o }
$p=Disposable;$c=Disposable;$script:job=@{action='preflight';process=$p;contain=$c}
CancelProbe
if(-not $p.disposed -or -not $c.disposed -or $script:job -or $next.Enabled -or -not $retry.Enabled){throw 'cancellation failed'}
$p=Disposable;$c=Disposable;$script:job=@{action='install';process=$p;contain=$c}
CancelProbe
if($p.disposed -or $c.disposed){throw 'cancel touched mutating operation'}
$new=@{action='status'};$script:job=$new;EndTask @{process=(Disposable);contain=$null}
if($script:job -ne $new){throw 'cleanup discarded chained status task'}
# Compile the actual C# types, but do not invoke kernel32 on this host.
$code=$ast.FindAll({param($x) $x -is [Management.Automation.Language.StringConstantExpressionAst] -and $x.Value.Contains('public sealed class MarkoProbeJob')},$true)[0].Value
Add-Type -TypeDefinition $code
'wait: normal, hang, EOF retention, cancel, mutation exclusion, chained retry; C# compiled (not Windows Job runtime)'
if($IsLinux){
 function RealWait($command,$limit,$expected){
  $p=New-Object Diagnostics.Process;$p.StartInfo.FileName='/bin/sh';$p.StartInfo.ArgumentList.Add('-c');$p.StartInfo.ArgumentList.Add($command);$p.StartInfo.UseShellExecute=$false;$p.StartInfo.RedirectStandardOutput=$true
  [void]$p.Start();$read=$p.StandardOutput.ReadToEndAsync();$clock=[Diagnostics.Stopwatch]::StartNew();$exitAt=$null
  try {
   do {$elapsed=$clock.Elapsed.TotalSeconds;$exited=$p.HasExited;if($exited -and $null -eq $exitAt){$exitAt=$elapsed};$age=if($null -eq $exitAt){0}else{$elapsed-$exitAt}
    $s=WaitState $elapsed $limit $exited $read.IsCompleted $age
    if($s -in @('running','draining')){Start-Sleep -Milliseconds 20}
   }while($s -in @('running','draining'))
   if($s -ne $expected){throw "real process wait: $s != $expected"}
   if($s -eq 'ready' -and $read.GetAwaiter().GetResult() -ne 'ok'){throw 'stdout lost'}
  }finally{if(-not $p.HasExited){$p.Kill();[void]$p.WaitForExit(1000)};$p.Dispose()}
 }
 RealWait 'printf ok' 4 'ready'
 RealWait 'exec sleep 4' 0.2 'timeout'
 RealWait 'sleep 3 & exit 0' 4 'eof-timeout'
 RealWait 'printf ok' 4 'ready'
 'actual child + async stdout + production timer policy: normal/hang/inherited-pipe/retry passed on host'
}
