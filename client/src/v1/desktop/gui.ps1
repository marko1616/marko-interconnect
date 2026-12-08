$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'

// Read-only workers wait for stdin before doing work: assign containment first.
public sealed class MarkoProbeJob : System.IDisposable {
 [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError=true)] static extern System.IntPtr CreateJobObject(System.IntPtr a, string n);
 [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(System.IntPtr j, int c, ref Limits l, uint size);
 [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(System.IntPtr j, System.IntPtr p);
 [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool CloseHandle(System.IntPtr h);
 [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] struct Basic {
  public long perProcess, perJob; public uint flags; public System.UIntPtr min, max; public uint active; public System.UIntPtr affinity; public uint priority, scheduling;
 }
 [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] struct Limits {
  public Basic basic; public ulong r1,r2,r3,r4,r5,r6; public System.UIntPtr processMemory,jobMemory,peakProcess,peakJob;
 }
 System.IntPtr handle;
 public MarkoProbeJob(System.Diagnostics.Process p) {
  handle=CreateJobObject(System.IntPtr.Zero,null); var l=new Limits();l.basic.flags=0x2000;
  if(handle==System.IntPtr.Zero || !SetInformationJobObject(handle,9,ref l,(uint)System.Runtime.InteropServices.Marshal.SizeOf(l)) || !AssignProcessToJobObject(handle,p.Handle)) {
   int e=System.Runtime.InteropServices.Marshal.GetLastWin32Error(); Dispose(); throw new System.ComponentModel.Win32Exception(e,"Cannot contain read-only preflight; no scan started");
  }
 }
 public void Dispose(){if(handle!=System.IntPtr.Zero){CloseHandle(handle);handle=System.IntPtr.Zero;}}
}
public sealed class MarkoProgress {
 readonly object gate=new object(); string errors=""; string stage="啟動唯讀背景工作";
 public string Errors {get {lock(gate){return errors;}}}
 public string Stage {get {lock(gate){return stage;}}}
 public void Attach(System.Diagnostics.Process p) {
  p.ErrorDataReceived += (sender,e) => { if(e.Data!=null && e.Data.StartsWith("MARKO_STAGE:")){lock(gate){stage=e.Data.Substring(12);}} else if(e.Data!=null){lock(gate){if(errors.Length<4096) errors+=(e.Data+"\n");}} };
  p.BeginErrorReadLine();
 }
}
'@
[Windows.Forms.Application]::EnableVisualStyles()
$script:exe=$env:MARKO_GUI_EXE
$script:job=$null;$script:preflight=$null;$script:connected=$false;$script:installed=$false;$script:suppress=$false;$script:nodes=$null;$script:lastRequest=$null;$script:dirty=$false;$script:lastPoll=[DateTime]::UtcNow
$form=New-Object Windows.Forms.Form
$form.Text='Marko';$form.ClientSize=New-Object Drawing.Size(880,720);$form.MinimumSize=New-Object Drawing.Size(896,759);$form.StartPosition='CenterScreen';$form.Font=New-Object Drawing.Font('Microsoft JhengHei UI',10)
$form.BackColor=[Drawing.Color]::FromArgb(245,247,250)
function Label($text,$x,$y,$w,$h){$c=New-Object Windows.Forms.Label;$c.Text=$text;$c.SetBounds($x,$y,$w,$h);$form.Controls.Add($c);return $c}
function Button($text,$x,$y,$w){$c=New-Object Windows.Forms.Button;$c.Text=$text;$c.SetBounds($x,$y,$w,34);$form.Controls.Add($c);return $c}
function Input($x,$y,$w){$c=New-Object Windows.Forms.TextBox;$c.SetBounds($x,$y,$w,30);$form.Controls.Add($c);return $c}
function Combo($x,$y,$w){$c=New-Object Windows.Forms.ComboBox;$c.DropDownStyle='DropDownList';$c.SetBounds($x,$y,$w,30);$form.Controls.Add($c);return $c}
$title=Label 'Marko  /  連接到你的伺服器' 24 20 820 35;$title.Font=New-Object Drawing.Font('Microsoft JhengHei UI',18,[Drawing.FontStyle]::Bold)
$network=Label '正在檢查元件、橋接關係與本機網路…（尚未讀取憑證）' 24 66 820 46
$baseLabel=Label '貼上連線字串，或 HTTPS API 位址' 24 118 490 24
$base=Input 24 146 820
$tokenLabel=Label '設備 Token（使用連線字串時留空；Forward / WG 共用）' 24 182 800 24
$token=Input 24 210 820;$token.UseSystemPasswordChar=$true
$next=Button '下一步 →' 680 248 164;$next.Enabled=$false
$rescan=Button '重新檢查' 710 104 134
$bridgeProbe=Button '橋接權限檢查' 540 104 160
$summary=Label '' 24 294 820 40
$profile=Combo 24 344 280
$mode=Combo 320 344 220;[void]$mode.Items.Add('全系統接管');[void]$mode.Items.Add('僅本機代理');$mode.SelectedIndex=0
$uplink=Combo 556 344 288
$enable=Button '立即啟用 Marko' 24 390 190;$enable.Enabled=$false
$forward=Button '停止轉發（保留 WG）' 230 390 220
$wg=Button '啟動 WG 內網' 466 390 170
$allStop=Button '全部停止' 652 390 192
$apply=Button '套用規則／模式／出口' 24 432 240
$nodesLabel=Label '節點組與出口（點選成員後直接套用並讀回確認）' 24 482 820 24
$group=Combo 24 514 280;$member=Combo 320 514 524
$detail=New-Object Windows.Forms.TextBox;$detail.SetBounds(24,558,820,98);$detail.Multiline=$true;$detail.ReadOnly=$true;$detail.ScrollBars='Vertical';$form.Controls.Add($detail)
$retry=Button '重試' 24 672 110
$export=Button '匯出診斷' 150 672 140
$settings=Button '更換憑證／更新元件' 306 672 240
$adopt=New-Object Windows.Forms.CheckBox;$adopt.Text='接管先前註冊的 Marko 服務（需提升）';$adopt.SetBounds(24,248,620,30);$form.Controls.Add($adopt)
$upgrade=Button '同步元件' 560 672 130
$remove=Button '移除服務' 706 672 138
$cancel=Button '取消預檢' 750 432 94;$cancel.Enabled=$false
$recover=Button '恢復中斷安裝' 560 432 180
$copy=Button '複製本機代理' 280 432 240
foreach($c in @($profile,$mode,$uplink,$forward,$wg,$allStop,$apply,$group,$member,$settings)){$c.Enabled=$false}
function ShowError($text){$script:pollPaused=$true;$detail.ForeColor=[Drawing.Color]::Firebrick;$detail.Text=$text+"`r`n可直接在本視窗重試、重新檢查網路或切換僅代理模式。不會安裝全機斷網規則。"}
function WriteGuiInput($writer,$payload){
 # One writer owns encoding, payload and EOF. Never mix BaseStream with StreamWriter.
 $writer.Write(($payload|ConvertTo-Json -Depth 20 -Compress));$writer.Close()
}
function TaskError($kind,$text){
 if($kind -eq 'preflight'){
  $network.Text='網路預檢失敗；背景工作已結束。可按重新檢查。'
  $next.Enabled=$false;$script:preflight=$null
  $script:lastProbe=@{state='failed';stage='preflight';running=$false}
 }
 ShowError $text
}
function PreflightReport($v,$action){
 $p=$v.topology.probe
 $role=if($null -eq $p.elevated){'未知'}elseif($p.elevated){'是'}else{'否'}
 $origin=if($action -eq 'preflight_admin'){'橋接權限檢查已返回'}else{'網路預檢已返回'}
 $lines=New-Object 'Collections.Generic.List[string]'
 $lines.Add(($origin+'；採集程序實際管理員：'+$role+'；Hyper-V 查詢：'+[string]$p.hyperv))
 $lines.Add(('External switches='+[string]$p.external_switches+'，ManagementOS adapters='+[string]$p.management_adapters))
 foreach($a in @($p.associations)){if($a){$lines.Add(('橋接關聯：'+$a.reason+'；host ifIndex='+($a.host_indices -join ',')+'；physical ifIndex='+($a.physical_indices -join ',')))}}
 foreach($r in @($v.topology.rejected)){if($r){$lines.Add(('排除 '+$r.name+' [ifIndex '+$r.index+']：'+$r.reason))}}
 foreach($w in @($v.topology.warnings)){if($w){$lines.Add([string]$w)}}
 if($p.hyperv -eq 'unavailable'){$lines.Add('缺少 Hyper-V 查詢命令；重複提升不會補上模組。')}
 elseif($p.elevated -eq $true -and -not @($v.topology.candidates).Count){$lines.Add('提升後仍未建立有效出口；請依上方具體關聯或綁定失敗原因處理，不需重按權限檢查。')}
 elseif($p.hyperv -eq 'failed' -and $p.elevated -eq $false){$lines.Add('非管理員查詢失敗，可用橋接權限檢查再取得唯讀結果。')}
 return ($lines -join "`r`n")
}
function BeginTask($action,$payload,$kind){
 if($script:job){return}
 $script:pollPaused=$false
 if($kind -notin @('status','nodes')){$script:lastRequest=@{action=$action;payload=$payload;kind=$kind}}
 $p=New-Object Diagnostics.Process
 $p.StartInfo.FileName=$script:exe;$p.StartInfo.Arguments='--ui-task '+$action;$p.StartInfo.UseShellExecute=$false;$p.StartInfo.CreateNoWindow=$true
 $p.StartInfo.RedirectStandardInput=$true;$p.StartInfo.RedirectStandardOutput=$true;$p.StartInfo.RedirectStandardError=$true
 $p.StartInfo.StandardOutputEncoding=New-Object Text.UTF8Encoding($false)
 $p.StartInfo.StandardErrorEncoding=New-Object Text.UTF8Encoding($false)
 $contain=$null
 try {
 # Windows PowerShell/.NET Framework derives stdin writer encoding from Console.
 # Core also exposes StandardInputEncoding; set it when available.
 [Console]::InputEncoding=New-Object Text.UTF8Encoding($false)
 if($p.StartInfo.PSObject.Properties['StandardInputEncoding']){$p.StartInfo.StandardInputEncoding=New-Object Text.UTF8Encoding($false)}
 [void]$p.Start()
 # Only read-only preflight is killable. Never kill install/service operations.
 if($action -eq 'preflight'){$contain=New-Object MarkoProbeJob($p)}
 $progress=New-Object MarkoProgress;$progress.Attach($p)
 $stdout=$p.StandardOutput.ReadToEndAsync()
 WriteGuiInput $p.StandardInput $payload
 $script:job=@{process=$p;stdout=$stdout;progress=$progress;kind=$kind;action=$action;contain=$contain;clock=[Diagnostics.Stopwatch]::StartNew();exitedAt=$null;limit=$(if($action -eq 'preflight'){90}else{300})}
 $cancel.Enabled=($action -eq 'preflight');$rescan.Enabled=$false;$retry.Enabled=$false
 }catch{if($contain){$contain.Dispose()};try{if(-not $p.HasExited){$p.Kill()}}catch{};$p.Dispose();TaskError $kind ('背景工作啟動失敗：'+$_.Exception.Message);return}
 $detail.ForeColor=[Drawing.Color]::FromArgb(45,55,70);$detail.Text='正在處理，請稍候…';$form.UseWaitCursor=$true
}
function WaitState($elapsed,$limit,$exited,$complete,$exitAge){
 if($elapsed -ge $limit){return 'timeout'}
 if(-not $exited){return 'running'}
 if($complete){return 'ready'}
 if($exitAge -ge 2){return 'eof-timeout'}
 return 'draining'
}
function EndTask($j){
 if($j.contain){$j.contain.Dispose()}
 $j.process.Dispose();if($script:job -and $script:job -ne $j){return};$script:job=$null;$form.UseWaitCursor=$false
 $cancel.Enabled=$false;$rescan.Enabled=$true;$retry.Enabled=$true
}
function CancelProbe(){
 if($script:job -and $script:job.action -eq 'preflight'){
  $j=$script:job;EndTask $j;$next.Enabled=$false
  $network.Text='預檢已取消；未讀取憑證，未修改網路。可按重新檢查。'
  ShowError '已取消唯讀預檢與其子工作。既有服務不受影響。'
 }
}
function Control($p,$kind){BeginTask 'control' $p $kind}
function Prefs(){return @{profile=[string]$profile.SelectedItem;mode=$(if($mode.SelectedIndex -eq 0){'capture'}else{'proxy'});uplink=$(if($uplink.SelectedIndex -ge 0){[string]$script:preflight.topology.candidates[$uplink.SelectedIndex].name}else{''})}}
function RenderNodes($v){
 $keep=[string]$group.SelectedItem;$script:suppress=$true;$script:nodes=$v;$group.Items.Clear();$member.Items.Clear()
 if($v.groups){foreach($g in $v.groups.PSObject.Properties){[void]$group.Items.Add($g.Name)}}
 if($group.Items.Count){$group.SelectedIndex=0;if($group.Items.Contains($keep)){$group.SelectedItem=$keep};RenderMembers}
 $script:suppress=$false
}
function MemberText($m){
 $labels=New-Object 'Collections.Generic.List[string]';$seen=@{}
 for($depth=0;$depth -lt 32;$depth++){
  if($m.node){$n=$script:nodes.names.PSObject.Properties[$m.node];$labels.Add($(if($n){$n.Value}else{$m.node}));break}
  if(-not $m.group -or $seen.ContainsKey($m.group)){break}
  $labels.Add(('群組：'+$m.group));$seen[$m.group]=$true
  $g=$script:nodes.groups.PSObject.Properties[$m.group];if(-not $g){break};$m=$g.Value.selected
 }
 return ($labels -join ' → ')
}
function RenderMembers(){
 $member.Items.Clear();if($group.SelectedIndex -lt 0 -or -not $script:nodes){return}
 $g=$script:nodes.groups.PSObject.Properties[[string]$group.SelectedItem].Value
 $selected=-1;$n=0
 foreach($m in $g.members){[void]$member.Items.Add((MemberText $m));if(($m|ConvertTo-Json -Compress) -eq ($g.selected|ConvertTo-Json -Compress)){$selected=$n};$n++}
 $member.SelectedIndex=$selected
}
function Dashboard($v){
 $script:installed=$true;$title.Text='Marko  /  總覽';$summary.Text=('Forward：'+$v.forward+'    WireGuard：'+$(if($v.wg_configured){$v.wg}else{'此設備未配置'})+'    設備：'+$v.device)
 $script:suppress=$true
 if($profile.Items.Count -eq 0){foreach($p in @('global-full','global-proxyonly','blacklist-full','blacklist-proxyonly','whitelist-full','whitelist-proxyonly')){[void]$profile.Items.Add($p)}}
 if(-not $script:dirty){$profile.SelectedItem=$v.preferences.profile;$mode.SelectedIndex=$(if($v.preferences.mode -eq 'capture'){0}else{1})
 for($j=0;$j -lt @($script:preflight.topology.candidates).Count;$j++){if($script:preflight.topology.candidates[$j].name -eq $v.preferences.uplink){$uplink.SelectedIndex=$j}}
 }
 $script:suppress=$false
 foreach($c in @($profile,$mode,$uplink,$enable,$forward,$wg,$allStop,$apply,$group,$member,$settings)){$c.Enabled=$true}
 $wg.Visible=[bool]$v.wg_configured;$wg.Text=$(if($v.wg -eq 'Running'){'停止 WG（先停轉發）'}else{'啟動 WG 內網'});$script:wgRunning=($v.wg -eq 'Running')
 $enable.Text='啟動轉發';$next.Visible=$false
 foreach($c in @($base,$token,$baseLabel,$tokenLabel)){$c.Visible=$false}
 if($v.forward -eq 'Stopped' -and $v.forward_error){$detail.Text=$v.forward_error}
}
$timer=New-Object Windows.Forms.Timer;$timer.Interval=150
$timer.Add_Tick({
 try {
 if(-not $script:job){if(-not $script:pollPaused -and $script:installed -and -not $base.Visible -and ([DateTime]::UtcNow-$script:lastPoll).TotalSeconds -gt 8){$script:lastPoll=[DateTime]::UtcNow;Control @{op='status'} 'status'};return}
 $j=$script:job;$elapsed=$j.clock.Elapsed.TotalSeconds;$exited=$j.process.HasExited
 if($exited -and $null -eq $j.exitedAt){$j.exitedAt=$elapsed}
 $state=WaitState $elapsed $j.limit $exited $j.stdout.IsCompleted $(if($null -eq $j.exitedAt){0}else{$elapsed-$j.exitedAt})
 if($j.kind -eq 'preflight'){$script:lastProbe=@{stage=$j.progress.Stage;elapsed_seconds=[int]$elapsed;state=$state;exited=$exited;pid=$j.process.Id};$network.Text=('網路預檢：'+$j.progress.Stage+' · '+[int]$elapsed+' / '+$j.limit+' 秒');$next.Enabled=$false}
 if($state -in @('running','draining')){return}
 if($state -in @('timeout','eof-timeout')){
  $stage=$j.progress.Stage;$pidText=$j.process.Id;EndTask $j
  if($j.action -ne 'preflight'){$script:lastRequest=$null;$retry.Enabled=$false}
  $network.Text='預檢／背景工作未完成。'
  ShowError ('等待已停止：'+$state+'；階段：'+$stage+'；PID '+$pidText+'。唯讀預檢可重新檢查；安裝或控制操作結果不明時請先重新讀取狀態／恢復中斷安裝，不要重複提交。')
  return
 }
 $script:job=$null;$form.UseWaitCursor=$false
 try{
  $out=$j.stdout.GetAwaiter().GetResult();$err='最後階段：'+$j.progress.Stage+'；'+$j.progress.Errors
  if(-not $out){throw ('背景工作沒有回應。'+$err)}
  try{$r=$out.TrimStart([char]0xFEFF)|ConvertFrom-Json}catch{throw 'worker -> GUI stdout：不是有效 JSON 回覆；未記錄回覆內容。'};if(-not $r.ok){throw $r.error};$v=$r.value
  $detail.ForeColor=[Drawing.Color]::FromArgb(45,55,70);$detail.Text='已完成。全系統接管不是 kill switch；停止後恢復一般網路。'
  switch($j.kind){
   'preflight'{
    $script:preflight=$v;$script:installed=[bool]$v.installed;$uplink.Items.Clear()
    foreach($c in @($v.topology.candidates)){[void]$uplink.Items.Add(($c.name+' ◀ '+($c.carrier -join ', ')))}
    $report=PreflightReport $v $j.action;$detail.Text=$report
    $bridgeProbe.Enabled=($v.topology.probe.elevated -ne $true -and $v.topology.probe.hyperv -eq 'failed')
    if($uplink.Items.Count){$uplink.SelectedIndex=0;$network.Text='網路預檢完成：'+[string]$uplink.SelectedItem;$next.Enabled=$true}else{$network.Text='找不到可驗證的外網出口；尚未讀取憑證。';ShowError ('無合格出口。'+"`r`n"+$report)}
    $tunnels=@($v.topology.rejected|ForEach-Object {$_.name});if($tunnels.Count){$network.Text+='  已排除：'+($tunnels -join ', ')}
    if(-not $v.active_capture -and (@($v.topology.stale).Count -or @($v.topology.collision).Count)){ShowError ('偵測到舊 Marko 介面或保留位址衝突；全系統接管暫不可用。可選僅代理。'+($v.topology.stale -join ', '));$mode.SelectedIndex=1}
    if($v.update_available -and $script:installed){$detail.Text='偵測到新版元件。可按「同步元件」一次提升更新，保留憑證。'}
    if($script:installed -and $uplink.Items.Count){Control @{op='status'} 'status'}
   }
   'connect'{
    $script:connected=$true;$profile.Items.Clear();foreach($p in $v.profiles){if($p.status -eq 'ready'){[void]$profile.Items.Add($p.key)}}
    if(-not $profile.Items.Count){throw '設定檔尚未就緒；請稍候按重試。'}
    $profile.SelectedIndex=0;if($profile.Items.Contains('blacklist-full')){$profile.SelectedItem='blacklist-full'}
    $summary.Text=('已識別 '+$v.device+'；'+$profile.Items.Count+' 個規則就緒；WireGuard：'+$(if($v.wg){'將自動取得並啟用'}else{'未配置'}))
    foreach($c in @($profile,$mode,$uplink,$enable)){$c.Enabled=$true};$enable.Text='立即啟用 Marko';$next.Enabled=$false
   }
   'install' {$script:connected=$false;$script:lastRequest=$null;$token.Clear();Control @{op='status'} 'status'}
   'removed' {$script:installed=$false;$detail.Text='服務已移除；憑證已清除。';$script:connected=$false;foreach($c in @($base,$token,$baseLabel,$tokenLabel,$next)){$c.Visible=$true};$next.Enabled=$true}
   'status' {Dashboard $v;if($v.forward -eq 'Running'){if(-not $script:nodes){Control @{op='nodes'} 'nodes'}}else{$script:nodes=$null;$group.Items.Clear();$member.Items.Clear()}}
   'nodes' {RenderNodes $v}
   'proxy' {[Windows.Forms.Clipboard]::SetText($v.socks+"`r`n"+$v.http);$detail.Text='已複製本機代理 URI（含本機密碼，不是設備 Token）。請只貼入自己的代理應用。';$script:lastRequest=$null}
   'select' {RenderNodes $v;$detail.Text='節點選擇已由服務讀回確認。'}
   default {$script:dirty=$false;$script:nodes=$null;Control @{op='status'} 'status'}
  }
 }catch{TaskError $j.kind $_.Exception.Message}
 EndTask $j
 }catch{$failure=$_.Exception.Message;if($script:job){EndTask $script:job};TaskError $j.kind ('背景工作監視失敗：'+$failure)}
})
$cancel.Add_Click({CancelProbe})
$rescan.Add_Click({BeginTask 'preflight' @{} 'preflight'})
$bridgeProbe.Add_Click({BeginTask 'preflight_admin' @{} 'preflight'})
$next.Add_Click({BeginTask 'connect' @{base=$base.Text;token=$token.Text} 'connect'})
$enable.Add_Click({if($script:installed -and -not $script:connected){Control @{op='start'} 'changed'}else{BeginTask 'install' @{base=$base.Text;token=$token.Text;preferences=(Prefs);adopt_legacy=$adopt.Checked} 'install'}})
$forward.Add_Click({Control @{op='stop_forward'} 'changed'})
$allStop.Add_Click({Control @{op='stop_all'} 'changed'})
$wg.Add_Click({if($script:wgRunning){if([Windows.Forms.MessageBox]::Show('停止 WG 前會先停止 Forward；內網連線會中斷。繼續？','停止內網','YesNo','Warning') -eq 'Yes'){Control @{op='stop_wg'} 'changed'}}else{Control @{op='start_wg'} 'changed'}})
$apply.Add_Click({Control @{op='configure';preferences=(Prefs)} 'changed'})
$group.Add_SelectedIndexChanged({if(-not $script:suppress){$script:suppress=$true;RenderMembers;$script:suppress=$false}})
$member.Add_SelectedIndexChanged({if(-not $script:suppress -and $member.SelectedIndex -ge 0){$g=$script:nodes.groups.PSObject.Properties[[string]$group.SelectedItem].Value;Control @{op='select';group=[string]$group.SelectedItem;member=$g.members[$member.SelectedIndex]} 'select'}})
$retry.Add_Click({if($script:lastRequest){BeginTask $script:lastRequest.action $script:lastRequest.payload $script:lastRequest.kind}})
$settings.Add_Click({$script:connected=$false;foreach($c in @($base,$token,$baseLabel,$tokenLabel,$next)){$c.Visible=$true};$next.Enabled=$true;$enable.Enabled=$false;$title.Text='Marko  /  更新共用憑證或元件（一次管理員確認）'})
$export.Add_Click({
 try{Add-Type -AssemblyName System.IO.Compression.FileSystem;$dir=Join-Path (Split-Path $script:exe) 'data\diagnostics';[IO.Directory]::CreateDirectory($dir)|Out-Null;$tmp=Join-Path $dir ([Guid]::NewGuid().ToString());[IO.Directory]::CreateDirectory($tmp)|Out-Null
 # Explicit allowlist: no raw credentials, policies, node passwords, or arbitrary stderr.
 @{topology=$script:preflight.topology;summary=$summary.Text;preflight_wait=$script:lastProbe;no_kill_switch=$true}|ConvertTo-Json -Depth 15|Set-Content -LiteralPath (Join-Path $tmp 'diagnostic.json') -Encoding UTF8
 $zip=Join-Path $dir ('marko-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'.zip');[IO.Compression.ZipFile]::CreateFromDirectory($tmp,$zip);Remove-Item -LiteralPath $tmp -Recurse;$detail.Text='已匯出（不含憑證或配置原件）：'+$zip
 }catch{ShowError $_.Exception.Message}
})
$copy.Add_Click({Control @{op='proxy_access'} 'proxy'})
$recover.Add_Click({BeginTask 'recover' @{} 'changed'})
foreach($control in @($profile,$mode,$uplink)){$control.Add_SelectedIndexChanged({if(-not $script:suppress){$script:dirty=$true}})}
$upgrade.Add_Click({BeginTask 'upgrade' @{} 'install'})
$remove.Add_Click({if([Windows.Forms.MessageBox]::Show('停止兩個服務並清除本機受保護憑證？不會清理未知網卡或歷史路由。','移除 Marko','YesNo','Warning') -eq 'Yes'){BeginTask 'remove' @{} 'removed'}})
$form.Add_Shown({$timer.Start();BeginTask 'preflight' @{} 'preflight'})
$form.Add_FormClosed({$timer.Stop();if($script:job){if($script:job.action -eq 'preflight'){CancelProbe}else{$script:job.process.Dispose()}}})
[void]$form.ShowDialog()
