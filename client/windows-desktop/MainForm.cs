using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
namespace MarkoDesktop {
sealed class MainForm:Form {
 readonly string exe;Worker job;PortableSession session,probeSession;bool serviceMode,wgConfigured,closing,closeReady,transitioning,forwardRunning,resumeAfterConfigure;string draftProfile="";CheckBox services;object preflight,nodes;bool installed,connected,suppress,dirty,wgRunning,pollPaused;
 string lastAction,lastKind;object lastPayload;DateTime lastPoll=DateTime.UtcNow;readonly Timer timer=new Timer{Interval=150};
 Label title,network,summary,baseLabel,tokenLabel;TextBox api,token,detail;ComboBox profile,mode,uplink,group,member;
 Button next,rescan,bridge,enable,forward,wg,allStop,apply,retry,settings,upgrade,remove,cancel,recover,copy,export;CheckBox adopt;
 readonly List<Control> mutating=new List<Control>();
 public MainForm(string backend){exe=backend;Text="Marko";ClientSize=new Size(920,760);MinimumSize=new Size(936,799);StartPosition=FormStartPosition.CenterScreen;Font=new Font("Microsoft JhengHei UI",10);BackColor=Color.FromArgb(245,247,250);AutoScaleMode=AutoScaleMode.Dpi;
  title=L("Marko 便攜版 / 連接到你的伺服器",24,16,870,36);title.Font=new Font(Font.FontFamily,18,FontStyle.Bold);
  network=L("正在掃描本機網卡與預設路由…",24,58,870,48);
  rescan=B("重新檢查",730,108,160,()=>Begin("preflight",Json.Map(),"preflight"));bridge=B("橋接權限檢查",540,108,180,()=>Begin("preflight_admin",Json.Map(),"preflight"));
  baseLabel=L("貼上連線字串，或 HTTPS API 位址",24,118,500,24);api=I(24,150,866);
  tokenLabel=L("設備 Token（連線字串可留空，Forward / WG 共用）",24,184,866,24);token=I(24,212,866);token.UseSystemPasswordChar=true;
  adopt=new CheckBox{Text="接管先前註冊的 Marko 服務（需提升）"};adopt.SetBounds(24,252,600,32);Controls.Add(adopt);adopt.Visible=false;services=new CheckBox{Text="常駐服務模式（明確選用）"};services.SetBounds(754,700,150,48);Controls.Add(services);services.CheckedChanged+=(s,e)=>{if(session!=null){services.Checked=false;Error("請先停止並退出本包視窗，再選服務模式；未操作舊服務。");return;}serviceMode=services.Checked;adopt.Visible=serviceMode;installed=connected=false;CredentialsVisible(true);Begin("preflight",Json.Map(),"preflight");};
  next=B("下一步 →",730,250,160,()=>Begin("connect",Json.Map("base",api.Text,"token",token.Text),"connect"));next.Enabled=false;
  summary=L("",24,294,866,40);profile=C(24,340,280);mode=C(320,340,220);uplink=C(556,340,334);mode.Items.AddRange(new object[]{"全系統接管","僅本機代理"});mode.SelectedIndex=1;
  enable=B("啟動本包 Marko",24,386,190,()=>{if(installed&&!connected)Control("start");else Begin("install",Json.Map("base",api.Text,"token",token.Text,"preferences",Prefs(),"adopt_legacy",adopt.Checked),"install");});
  forward=B("停止轉發（保留 WG）",230,386,220,()=>Control("stop_forward"));wg=B("啟動 WG 內網",466,386,180,()=>{if(!wgRunning||Confirm("停止 WG 前會先停 Forward，內網連線會中斷。繼續？"))Control(wgRunning?"stop_wg":"start_wg");});allStop=B("全部停止",662,386,228,()=>Control("stop_all"));
  apply=B("套用規則／模式／出口",24,430,240,()=>Begin("control",Json.Map("op","configure","preferences",Prefs()),"changed"));copy=B("複製本機代理",280,430,210,()=>Begin("control",Json.Map("op","proxy_access"),"proxy"));recover=B("停止本包／服務恢復",510,430,220,()=>{if(serviceMode)Begin("recover",Json.Map(),"changed");else Control("stop_all");});cancel=B("取消預檢",750,430,140,CancelProbe);cancel.Enabled=false;
  L("出口（唯一已驗證出口自動選定；其餘需手動選擇）：",24,477,866,24);
  group=C(24,510,280);member=C(320,510,570);detail=I(24,552,866);detail.Height=128;detail.Multiline=true;detail.ReadOnly=true;detail.ScrollBars=ScrollBars.Vertical;
  retry=B("重試",24,700,100,()=>{if(lastAction!=null)Begin(lastAction,lastPayload,lastKind);});export=B("匯出診斷",134,700,130,Export);settings=B("更換共用憑證",274,700,200,()=>{connected=false;CredentialsVisible(true);next.Enabled=uplink.SelectedIndex>=0;enable.Enabled=false;});upgrade=B("檢查元件",484,700,120,()=>Begin(serviceMode?"upgrade":"preflight",Json.Map(),serviceMode?"install":"preflight"));remove=B("清除本包憑證",614,700,130,()=>{if(serviceMode){if(Confirm("移除本程式常駐服務及受保護憑證？"))Begin("remove",Json.Map(),"removed");}else if(Confirm("停止本包工作並清除本資料夾憑證？保留偏好，不操作常駐服務。")){Begin("forget",Json.Map(),"clear-portable");}});
  mutating.AddRange(new Control[]{next,bridge,enable,forward,wg,allStop,apply,settings,upgrade,remove,recover,copy,profile,mode,uplink,group,member,adopt,api,token,services});
  foreach(var c in new Control[]{profile,mode,uplink,enable,forward,wg,allStop,apply,group,member,settings,copy})c.Enabled=false;
  foreach(var c in new[]{profile,mode,uplink})c.SelectedIndexChanged+=(s,e)=>{if(!suppress)dirty=true;};
  group.SelectedIndexChanged+=(s,e)=>{if(!suppress){suppress=true;RenderMembers();suppress=false;}};
  member.SelectionChangeCommitted+=(s,e)=>{if(!suppress&&member.SelectedIndex>=0&&group.SelectedIndex>=0){object g=Json.Get(Json.Get(nodes,"groups"),Convert.ToString(group.SelectedItem));var choices=Json.Arr(Json.Get(g,"members"));Begin("control",Json.Map("op","select","group",Convert.ToString(group.SelectedItem),"member",choices[member.SelectedIndex]),"select");}};
  uplink.SelectionChangeCommitted+=(s,e)=>{next.Enabled=job==null&&uplink.SelectedIndex>=0;detail.Text="已選擇出口："+uplink.Text+"\r\n結果：尚未套用，網路設定未變更。\r\n下一步："+(installed?"按「套用規則／模式／出口」使其生效。":"輸入伺服器位址與設備 Token，按「下一步」。");};
  timer.Tick+=(s,e)=>TickWorker();Shown+=(s,e)=>{LoadDraft();timer.Start();Begin("preflight",Json.Map(),"preflight");};
  api.Leave+=(s,e)=>SaveDraft();foreach(var c in new[]{profile,mode})c.SelectionChangeCommitted+=(s,e)=>SaveDraft();
  FormClosing+=async (s,e)=>{
   if(closing){e.Cancel=!closeReady;return;}
   if(transitioning||(job!=null&&!job.ReadOnly)){e.Cancel=true;Error("工作尚未完成；先等候有界結果。未強殺網路恢復工作。");return;}
   CancelProbe();timer.Stop();SaveDraft();
   if(session!=null){e.Cancel=true;closing=true;network.Text="正在停止本包 Forward / WG，恢復本次路由…";try{var owner=session;await System.Threading.Tasks.Task.Run(()=>owner.Dispose());session=null;closeReady=true;Close();}catch(Exception ex){closing=false;timer.Start();Error(ex.Message);}}
  };

 }
 Label L(string text,int x,int y,int w,int h){var c=new Label{Text=text};c.SetBounds(x,y,w,h);Controls.Add(c);return c;}
 TextBox I(int x,int y,int w){var c=new TextBox();c.SetBounds(x,y,w,30);Controls.Add(c);return c;}
 ComboBox C(int x,int y,int w){var c=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList};c.SetBounds(x,y,w,30);Controls.Add(c);return c;}
 Button B(string text,int x,int y,int w,Action fn){var c=new Button{Text=text};c.SetBounds(x,y,w,34);c.Click+=(s,e)=>{try{fn();}catch(Exception ex){Error(ex.Message);}};Controls.Add(c);return c;}
 bool Confirm(string s){return MessageBox.Show(this,s,"Marko",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)==DialogResult.Yes;}
 void Error(string s){pollPaused=true;detail.ForeColor=Color.Firebrick;detail.Text="失敗："+s+"\r\n下一步：確認上述原因後按「重試」或「重新檢查」。";}
 void TaskError(string kind,string s){resumeAfterConfigure=false;if(kind=="preflight"){preflight=null;next.Enabled=false;bridge.Enabled=true;network.Text="預檢失敗；可按「重新檢查」重試。";}Error(s);}
 void CredentialsVisible(bool visible){foreach(var c in new Control[]{api,token,baseLabel,tokenLabel,next})c.Visible=visible;adopt.Visible=visible&&serviceMode;}
 object Prefs(){var choices=Json.Arr(Json.Get(Json.Get(preflight,"topology"),"candidates"));if(uplink.SelectedIndex<0||uplink.SelectedIndex>=choices.Length)throw new InvalidOperationException("請單選一個可信、可用出口");if(profile.SelectedIndex<0)throw new InvalidOperationException("請選規則");return Json.Map("profile",Convert.ToString(profile.SelectedItem),"mode",mode.SelectedIndex==0?"capture":"proxy","uplink",Json.Text(choices[uplink.SelectedIndex],"name"));}
 void Control(string op){Begin("control",Json.Map("op",op),"changed");}
 Dictionary<Control,bool> saved;
 async void Begin(string action,object payload,string kind){if(job!=null||transitioning)return;transitioning=true;if(kind!="status"&&kind!="nodes"){lastAction=action;lastPayload=payload;lastKind=kind;}pollPaused=false;
  try{
   if(!serviceMode&&(action=="install"||action=="control"||action=="forget")){
    string op=Json.Text(payload,"op");bool starts=action=="install"||op=="start"||op=="start_wg"||op=="configure";
    object prefs=action=="install"||op=="configure"?Json.Get(payload,"preferences"):PrefsOrNull();
    bool elevate=starts&&(wgConfigured||op=="start_wg"||Json.Text(prefs,"mode")=="capture");
    if(session!=null&&!session.CanReuse){session.DisposeBroken();session=null;}
    if(session!=null&&elevate&&!session.Elevated){if(!Confirm("此操作需要 UAC；會先停止本包工作，再建立臨時提升程序。不安裝服務、不接管其他資料夾。繼續？"))return;resumeAfterConfigure=op=="configure"&&forwardRunning;Enabled=false;try{var previous=session;await System.Threading.Tasks.Task.Run(()=>previous.Dispose());session=null;}finally{Enabled=true;}}
    if(session==null)session=new PortableSession(exe,elevate);
    job=new Worker(session,action,payload,kind);if(action=="install"||op=="configure")job.Stage="所選出口綁定資料檢查與套用";
   }else if(!serviceMode&&action=="preflight_admin"){
    probeSession=new PortableSession(exe,true,true);job=new Worker(probeSession,"preflight",Json.Map(),kind);
   }else job=new Worker(exe,action,payload,kind,serviceMode);
saved=mutating.ToDictionary(x=>x,x=>x.Enabled);foreach(var c in mutating)c.Enabled=false;cancel.Enabled=job.ReadOnly;retry.Enabled=rescan.Enabled=false;UseWaitCursor=true;detail.ForeColor=Color.FromArgb(45,55,70);detail.Text="正在處理…";}
  catch(Exception e){job=null;TaskError(kind,"背景工作啟動失敗："+e.Message);}finally{transitioning=false;}
 }
 void End(Worker w){if(w.Kind!="preflight"&&w.Kind!="status"&&w.Kind!="nodes")network.Text="操作已結束，詳情見下方日誌。";w.Dispose();job=null;if(probeSession!=null){var temp=probeSession;probeSession=null;System.Threading.Tasks.Task.Run(()=>{try{temp.Dispose();}catch{}});}UseWaitCursor=false;cancel.Enabled=false;retry.Enabled=rescan.Enabled=true;if(saved!=null)foreach(var kv in saved)kv.Key.Enabled=kv.Value;saved=null;}
 void CancelProbe(){if(job==null||!job.ReadOnly)return;var w=job;End(w);preflight=null;next.Enabled=false;network.Text="已取消預檢；未修改網路。";Error("已取消本次預檢。影響：無網路變更。");}
 void TickWorker(){try{if(job==null){if(installed&&!pollPaused&&!api.Visible&&(DateTime.UtcNow-lastPoll).TotalSeconds>8){lastPoll=DateTime.UtcNow;Begin("control",Json.Map("op","status"),"status");}return;}
  var w=job;string state=w.WaitState();if(w.Kind=="preflight")network.Text="網路預檢："+w.CurrentStage()+" · "+(int)w.Clock.Elapsed.TotalSeconds+" / "+(w.ReadOnly?90:300)+" 秒";
  if(w.Kind!="preflight"&&w.Kind!="status"&&w.Kind!="nodes")network.Text=w.CurrentStage()+" · "+(int)w.Clock.Elapsed.TotalSeconds+" / 300 秒";
  if(state=="running"||state=="draining")return;
  if(state!="ready"){string stage=w.CurrentStage();End(w);if(!w.ReadOnly){lastAction=null;lastPayload=null;retry.Enabled=false;}TaskError(w.Kind,"等待已停止："+state+"，階段："+stage+"。唯讀預檢可重試；控制／安裝結果不明請先重新讀狀態或恢復，勿重複提交。");return;}
  string output;try{output=w.Output.GetAwaiter().GetResult();}catch(Exception e){string stage=w.CurrentStage();End(w);if(w.IsPipeSession&&session!=null&&!session.CanReuse){session.DisposeBroken();session=null;}TaskError(w.Kind,PortablePipePolicy.FormatTransportError(w.IsPipeSession,stage,e.Message));return;}
  End(w);object reply;try{reply=Json.Read(output);}catch{TaskError(w.Kind,PortablePipePolicy.FormatInvalidJsonError(w.IsPipeSession));return;}
  Store(Json.Get(reply,"storage"));if(!Json.Yes(reply,"ok")){TaskError(w.Kind,Json.Text(reply,"error"));return;}Complete(w,Json.Get(reply,"value"));
 }catch(Exception e){string kind=job==null?"unknown":job.Kind;if(job!=null)End(job);TaskError(kind,"監視背景工作失敗："+e.Message);}}
 void Complete(Worker w,object v){detail.ForeColor=Color.FromArgb(45,55,70);detail.Text=(v is string&&(string)v!="")?(string)v:"操作完成。";
  switch(w.Kind){
   case "preflight":{
    preflight=v;installed=Json.Yes(v,"installed");var top=Json.Get(v,"topology");var choices=Json.Arr(Json.Get(top,"candidates"));suppress=true;uplink.Items.Clear();foreach(var c in choices)uplink.Items.Add(Json.Text(c,"name")+" [IPv4:"+(Json.Yes(c,"ipv4")?"可用":"不可用")+", IPv6:"+(Json.Yes(c,"ipv6")?"可用":"不可用")+"] "+(Json.Yes(c,"manual")?"[需手動選擇]":"← "+String.Join(",",Json.Arr(Json.Get(c,"carrier")))));uplink.SelectedIndex=choices.Length==1&&!Json.Yes(choices[0],"manual")?0:-1;suppress=false;uplink.Enabled=choices.Length>0;next.Enabled=uplink.SelectedIndex>=0;
    network.Text=choices.Length==0?"未找到可用出口。":uplink.SelectedIndex>=0?"預檢完成：已自動選定出口 "+Json.Text(choices[0],"name")+"。":"預檢完成：找到 "+choices.Length+" 個可用出口，請於下方選擇。";
    var p=Json.Get(top,"probe");var lines=new List<string>{(w.Action=="preflight_admin"?"提升權限預檢完成":"預檢完成")+"（管理員="+Json.Text(p,"elevated")+"，方式="+Json.Text(p,"hyperv")+"）：可用出口 "+choices.Length+" 個。"};
    foreach(var c in choices){
     string f4=Json.Yes(c,"ipv4")?"IPv4 可用（位址+預設路由+socket 綁定成功）":(Json.Text(c,"ipv4_bind_error")!=""?"IPv4 socket 綁定失敗（"+Json.Text(c,"ipv4_bind_error")+"）":"IPv4 無預設路由");
     string f6=Json.Yes(c,"ipv6")?"IPv6 可用（位址+預設路由+socket 綁定成功）":(Json.Text(c,"ipv6_bind_error")!=""?"IPv6 socket 綁定失敗（"+Json.Text(c,"ipv6_bind_error")+"）":"IPv6 無預設路由");
     string note=Json.Yes(c,"manual")?"；下層實體成員未回報（"+Json.Text(c,"association_reason")+"），需手動選擇並在啟動前做連通探測。":"；下層實體："+String.Join(",",Json.Arr(Json.Get(c,"carrier")))+"。";
     lines.Add("可用出口 "+Json.Text(c,"name")+" [ifIndex "+Json.Text(c,"index")+"]："+f4+"；"+f6+note);
    }
    foreach(var r in Json.Arr(Json.Get(top,"warnings")))lines.Add("提醒："+Convert.ToString(r));
    foreach(var r in Json.Arr(Json.Get(top,"rejected")))lines.Add("排除 "+Json.Text(r,"name")+" [ifIndex "+Json.Text(r,"index")+"]："+Json.Text(r,"reason"));
    if(Json.Text(v,"credential_warning")!="")lines.Add("憑證狀態："+Json.Text(v,"credential_warning"));
    if(!Json.Yes(v,"active_capture")&&(Json.Arr(Json.Get(top,"stale")).Length>0||Json.Arr(Json.Get(top,"collision")).Length>0)){mode.SelectedIndex=1;lines.Add("衝突：偵測到殘留 Marko 介面或位址；影響：已切換為「僅本機代理」，未啟用全系統接管。下一步：可先點「恢復」或使用代理模式。");}
    lines.Add(choices.Length==0?"影響：目前無可用出口，無法啟動。下一步：檢查網路連線後按「重新檢查」。":uplink.SelectedIndex>=0?"下一步：輸入伺服器位址與設備 Token，按「下一步」。":"下一步：在上方下拉選單手動選擇出口，再輸入伺服器位址與設備 Token。");
    detail.Text=String.Join("\r\n",lines);
    bridge.Enabled=!Json.Yes(p,"elevated");
    if(installed)Begin("control",Json.Map("op","status"),"status");break;
   }
   case "connect":connected=true;wgConfigured=Json.Yes(v,"wg");profile.Items.Clear();foreach(var p in Json.Arr(Json.Get(v,"profiles")))if(Json.Text(p,"status")=="ready")profile.Items.Add(Json.Text(p,"key"));if(profile.Items.Count==0)throw new InvalidOperationException("配置尚未就緒，可稍後重試");profile.SelectedIndex=0;if(profile.Items.Contains("blacklist-full"))profile.SelectedItem="blacklist-full";if(profile.Items.Contains(draftProfile))profile.SelectedItem=draftProfile;summary.Text="設備："+Json.Text(v,"device")+"；WG："+(Json.Yes(v,"wg")?"已配置（共用憑證）":"未配置");profile.Enabled=mode.Enabled=uplink.Enabled=enable.Enabled=true;next.Enabled=false;detail.Text="已連線伺服器（設備："+Json.Text(v,"device")+"，WG："+(Json.Yes(v,"wg")?"已配置":"未配置")+"，可用規則："+profile.Items.Count+" 個）。\r\n下一步：確認規則、模式與出口後，按「啟動本包 Marko」。";break;
   case "install":connected=false;lastAction=null;lastPayload=null;token.Clear();Begin("control",Json.Map("op","status"),"status");break;
   case "clear-portable":{File.Delete(Data("session.json"));installed=connected=false;CredentialsVisible(true);token.Clear();Begin("preflight",Json.Map(),"preflight");break;}
   case "removed":installed=connected=false;CredentialsVisible(true);next.Enabled=uplink.SelectedIndex>=0;detail.Text="已移除常駐服務與憑證。\r\n下一步：如需重新啟用，請重新輸入伺服器位址與憑證。";break;
   case "status":Dashboard(v);if(Json.Text(v,"forward")=="Running"&&nodes==null)Begin("control",Json.Map("op","nodes"),"nodes");else if(Json.Text(v,"forward")!="Running"){nodes=null;group.Items.Clear();member.Items.Clear();}break;
   case "nodes":case "select":RenderNodes(v);if(w.Kind=="select")detail.Text="已切換節點並讀回確認。";break;
   case "proxy":Clipboard.SetText(Json.Text(v,"socks")+"\r\n"+Json.Text(v,"http"));detail.Text="已複製本機 SOCKS5/HTTP 代理位址至剪貼簿。";lastAction=null;lastPayload=null;break;
   default:dirty=false;nodes=null;if(resumeAfterConfigure){resumeAfterConfigure=false;Control("start");break;}Begin("control",Json.Map("op","status"),"status");break;
  }
 }
 void Dashboard(object v){installed=true;forwardRunning=Json.Text(v,"forward")=="Running";wgConfigured=Json.Yes(v,"wg_configured");title.Text=serviceMode?"Marko / 常駐服務":"Marko 便攜版 / 本資料夾";summary.Text="Forward："+Json.Text(v,"forward")+"    WG："+(Json.Yes(v,"wg_configured")?Json.Text(v,"wg"):"設備未配置")+"    設備："+Json.Text(v,"device");suppress=true;
  if(profile.Items.Count==0)profile.Items.AddRange(new object[]{"global-full","global-proxyonly","blacklist-full","blacklist-proxyonly","whitelist-full","whitelist-proxyonly"});
  if(!dirty){var p=Json.Get(v,"preferences");profile.SelectedItem=Json.Text(p,"profile");mode.SelectedIndex=Json.Text(p,"mode")=="capture"?0:1;var choices=Json.Arr(Json.Get(Json.Get(preflight,"topology"),"candidates"));for(int i=0;i<choices.Length;i++)if(Json.Text(choices[i],"name")==Json.Text(p,"uplink"))uplink.SelectedIndex=i;}
  suppress=false;foreach(var c in new Control[]{profile,mode,uplink,enable,forward,wg,allStop,apply,group,member,settings,copy})c.Enabled=true;
  wg.Visible=Json.Yes(v,"wg_configured");wgRunning=Json.Text(v,"wg")=="Running";wg.Text=wgRunning?"停止 WG（先停轉發）":"啟動 WG 內網";enable.Text="啟動轉發";CredentialsVisible(false);
  if(Json.Text(v,"path_probe")!="")detail.Text=Json.Text(v,"path_probe");
  if(Json.Text(v,"forward")=="Stopped"&&!String.IsNullOrEmpty(Json.Text(v,"forward_error")))detail.Text=Json.Text(v,"forward_error");
 }
 void RenderNodes(object v){string keep=Convert.ToString(group.SelectedItem);suppress=true;nodes=v;group.Items.Clear();member.Items.Clear();foreach(var k in Json.Obj(Json.Get(v,"groups")).Keys)group.Items.Add(k);if(group.Items.Count>0){group.SelectedIndex=0;if(group.Items.Contains(keep))group.SelectedItem=keep;RenderMembers();}suppress=false;}
 string MemberText(object m){var labels=new List<string>();var seen=new HashSet<string>();for(int depth=0;depth<32;depth++){string n=Json.Text(m,"node");if(n!=""){var name=Json.Text(Json.Get(nodes,"names"),n);labels.Add(name==""?n:name);break;}string g=Json.Text(m,"group");if(g==""||!seen.Add(g))break;labels.Add("群組："+g);m=Json.Get(Json.Get(Json.Get(nodes,"groups"),g),"selected");}return String.Join(" → ",labels);}
 void RenderMembers(){member.Items.Clear();if(group.SelectedIndex<0)return;var g=Json.Get(Json.Get(nodes,"groups"),Convert.ToString(group.SelectedItem));object selected=Json.Get(g,"selected");int i=0,chosen=-1;foreach(var m in Json.Arr(Json.Get(g,"members"))){member.Items.Add(MemberText(m));if(Json.Codec.Serialize(m)==Json.Codec.Serialize(selected))chosen=i;i++;}member.SelectedIndex=chosen;}
 string Data(string name){string path=PortableLayout.Data(exe,name);Directory.CreateDirectory(Path.GetDirectoryName(path));return path;}
 void Atomic(string name,object value){string dest=Data(name),temp=dest+"."+Guid.NewGuid().ToString("N")+".tmp";File.WriteAllText(temp,Json.Codec.Serialize(value),new System.Text.UTF8Encoding(false));if(File.Exists(dest))File.Replace(temp,dest,null);else File.Move(temp,dest);}
 void Store(object storage){if(storage==null||serviceMode)return;Atomic("session.json",Json.Map("credential",Json.Text(storage,"credential")));Atomic("preferences.json",Json.Get(storage,"preferences"));}
 object PrefsOrNull(){try{return Prefs();}catch{return Json.Map("mode",mode.SelectedIndex==0?"capture":"proxy");}}
 void SaveDraft(){try{string safe=PortableLayout.PreferenceBase(api.Text);if(safe==""&&File.Exists(Data("preferences.json")))safe=PortableLayout.PreferenceBase(Json.Text(Json.Read(File.ReadAllText(Data("preferences.json"))),"base"));Atomic("draft.json",Json.Map("base",safe,"profile",Convert.ToString(profile.SelectedItem),"mode",mode.SelectedIndex==0?"capture":"proxy"));}catch(Exception e){Error("偏好儲存失敗："+e.Message);}}
 void LoadDraft(){try{string p=Data("draft.json");if(!File.Exists(p))p=Data("preferences.json");if(File.Exists(p)){var d=Json.Read(File.ReadAllText(p));api.Text=Json.Text(d,"base");draftProfile=Json.Text(d,"profile");mode.SelectedIndex=Json.Text(d,"mode")=="capture"?0:1;}}catch(Exception e){Error("本包偏好無法讀取："+e.Message);}}
 void Export(){string dir=Path.Combine(Path.GetDirectoryName(exe),"data","diagnostics");Directory.CreateDirectory(dir);string path=Path.Combine(dir,"marko-"+DateTime.UtcNow.ToString("yyyyMMdd-HHmmss")+".json");File.WriteAllText(path,Json.Codec.Serialize(Json.Map("topology",Json.Get(preflight,"topology"),"no_kill_switch",true)),new System.Text.UTF8Encoding(false));detail.Text="已匯出拓撲診斷檔（已排除憑證）："+path;}
}
}
