$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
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
$recover=Button '恢復中斷安裝' 560 432 180
$copy=Button '複製本機代理' 280 432 240
foreach($c in @($profile,$mode,$uplink,$forward,$wg,$allStop,$apply,$group,$member,$settings)){$c.Enabled=$false}
function ShowError($text){$detail.ForeColor=[Drawing.Color]::Firebrick;$detail.Text=$text+"`r`n可直接在本視窗重試、重新檢查網路或切換僅代理模式。不會安裝全機斷網規則。"}
function BeginTask($action,$payload,$kind){
 if($script:job){return}
 if($kind -notin @('status','nodes')){$script:lastRequest=@{action=$action;payload=$payload;kind=$kind}}
 $p=New-Object Diagnostics.Process
 $p.StartInfo.FileName=$script:exe;$p.StartInfo.Arguments='--ui-task '+$action;$p.StartInfo.UseShellExecute=$false;$p.StartInfo.CreateNoWindow=$true
 $p.StartInfo.RedirectStandardInput=$true;$p.StartInfo.RedirectStandardOutput=$true;$p.StartInfo.RedirectStandardError=$true
 $p.StartInfo.StandardOutputEncoding=New-Object Text.UTF8Encoding($false)
 $p.StartInfo.StandardErrorEncoding=New-Object Text.UTF8Encoding($false)
 [void]$p.Start();$bytes=[Text.Encoding]::UTF8.GetBytes(($payload|ConvertTo-Json -Depth 20 -Compress));$p.StandardInput.BaseStream.Write($bytes,0,$bytes.Length);$p.StandardInput.Close()
 $script:job=@{process=$p;stdout=$p.StandardOutput.ReadToEndAsync();stderr=$p.StandardError.ReadToEndAsync();kind=$kind}
 $detail.ForeColor=[Drawing.Color]::FromArgb(45,55,70);$detail.Text='正在處理，請稍候…';$form.UseWaitCursor=$true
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
 if(-not $script:job){if($script:installed -and -not $base.Visible -and ([DateTime]::UtcNow-$script:lastPoll).TotalSeconds -gt 8){$script:lastPoll=[DateTime]::UtcNow;Control @{op='status'} 'status'};return}
 $j=$script:job;if(-not $j.process.HasExited){return}
 if(-not $j.stdout.IsCompleted -or -not $j.stderr.IsCompleted){return}
 $script:job=$null;$form.UseWaitCursor=$false
 try{
  $out=$j.stdout.Result;$err=$j.stderr.Result
  if(-not $out){throw ('背景工作沒有回應。'+$err)}
  $r=$out|ConvertFrom-Json;if(-not $r.ok){throw $r.error};$v=$r.value
  $detail.ForeColor=[Drawing.Color]::FromArgb(45,55,70);$detail.Text='已完成。全系統接管不是 kill switch；停止後恢復一般網路。'
  switch($j.kind){
   'preflight'{
    $script:preflight=$v;$script:installed=[bool]$v.installed;$uplink.Items.Clear()
    foreach($c in @($v.topology.candidates)){[void]$uplink.Items.Add(($c.name+' ◀ '+($c.carrier -join ', ')))}
    if($uplink.Items.Count){$uplink.SelectedIndex=0;$network.Text='網路預檢完成：'+[string]$uplink.SelectedItem;$next.Enabled=$true}else{$network.Text='找不到可驗證的外網出口；尚未讀取憑證。';ShowError ('無合格出口。若 Hyper-V 查詢權限不足，可按「橋接權限檢查」授權唯讀預檢，不會啟動服務或改路由。'+($v.topology.warnings -join "`r`n"))}
    $tunnels=@($v.topology.adapters|Where-Object {-not $_.physical -and -not $_.external}|ForEach-Object {$_.name});if($tunnels.Count){$network.Text+='  已排除：'+($tunnels -join ', ')}
    if(-not $v.active_capture -and (@($v.topology.stale).Count -or @($v.topology.collision).Count)){ShowError ('偵測到舊 Marko 介面或保留位址衝突；全系統接管暫不可用。可選僅代理。'+($v.topology.stale -join ', '));$mode.SelectedIndex=1}
    if($v.update_available -and $script:installed){$detail.Text='偵測到新版元件。可按「同步元件」一次提升更新，保留憑證。'}
    if($script:installed){Control @{op='status'} 'status'}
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
 }catch{ShowError $_.Exception.Message}
 $j.process.Dispose()
})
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
 @{topology=$script:preflight.topology;summary=$summary.Text;no_kill_switch=$true}|ConvertTo-Json -Depth 15|Set-Content -LiteralPath (Join-Path $tmp 'diagnostic.json') -Encoding UTF8
 $zip=Join-Path $dir ('marko-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'.zip');[IO.Compression.ZipFile]::CreateFromDirectory($tmp,$zip);Remove-Item -LiteralPath $tmp -Recurse;$detail.Text='已匯出（不含憑證或配置原件）：'+$zip
 }catch{ShowError $_.Exception.Message}
})
$copy.Add_Click({Control @{op='proxy_access'} 'proxy'})
$recover.Add_Click({BeginTask 'recover' @{} 'changed'})
foreach($control in @($profile,$mode,$uplink)){$control.Add_SelectedIndexChanged({if(-not $script:suppress){$script:dirty=$true}})}
$upgrade.Add_Click({BeginTask 'upgrade' @{} 'install'})
$remove.Add_Click({if([Windows.Forms.MessageBox]::Show('停止兩個服務並清除本機受保護憑證？不會清理未知網卡或歷史路由。','移除 Marko','YesNo','Warning') -eq 'Yes'){BeginTask 'remove' @{} 'removed'}})
$form.Add_Shown({$timer.Start();BeginTask 'preflight' @{} 'preflight'})
$form.Add_FormClosed({$timer.Stop();if($script:job){$script:job.process.Dispose()}})
[void]$form.ShowDialog()
