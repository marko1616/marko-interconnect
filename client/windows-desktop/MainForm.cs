using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
namespace MarkoDesktop {
sealed class MainForm:Form {
 readonly string exe;Worker job;PortableSession session,probeSession;bool serviceMode,wgConfigured,closing,closeReady,transitioning,forwardRunning,resumeAfterConfigure;string draftProfile="";CheckBox services,adopt,tunCheck,allowLan,authReq;object preflight,nodes,lastRecovery;bool installed,connected,suppress,dirty,wgRunning,pollPaused;
 readonly PortableLog journal; long lastLogSeq; int logPid; string tunEvents=""; ComboBox logLevel; string lastApiReadFailure; string lastAction,lastKind;object lastPayload;DateTime lastPoll=DateTime.UtcNow;readonly Timer timer=new Timer{Interval=150};
 Label title,network,summary,baseLabel,tokenLabel,tunHint,mixedLabel;TextBox api,token,listenAddr,listenPort,proxyUser,proxyPass,detail;ComboBox profile,uplink,group,member;
 Button next,rescan,bridge,recoverTop,enable,forward,wg,allStop,apply,retry,settings,upgrade,remove,cancel,recover,copy,export;
 readonly List<Control> mutating=new List<Control>();
 public MainForm(string backend){exe=backend;Text="interconn-client";ClientSize=new Size(960,860);MinimumSize=new Size(976,899);StartPosition=FormStartPosition.CenterScreen;Font=new Font("Segoe UI",9.5f);BackColor=Color.FromArgb(245,247,250);AutoScaleMode=AutoScaleMode.Dpi;
  title=L("interconn-client / Portable",24,14,500,34);title.Font=new Font(Font.FontFamily,16,FontStyle.Bold);
  journal=new PortableLog(Path.Combine(Path.GetDirectoryName(exe),"data","logs"));
  title.Width=300; L("View level:",324,20,68,24);logLevel=C(392,17,134);
  logLevel.Items.AddRange(new object[]{"Off","Fatal","Error","Warn","Info","Debug","Trace"});logLevel.SelectedItem="Info";
  string levelFile=Path.Combine(Path.GetDirectoryName(exe),"data","view-log-level.txt");
  try{if(File.Exists(levelFile)){string level=File.ReadAllText(levelFile).Trim();if(level=="Errors")level="Error";if(logLevel.Items.Contains(level))logLevel.SelectedItem=level;}}catch(IOException){}
  journal.Threshold="Info";journal.Write("INFO","gui","app.start","Portable UI started",DateTime.UtcNow);
  FormClosed+=(s,e)=>{journal.Write("INFO","gui","app.stop","Portable UI closed",DateTime.UtcNow);journal.Close();};
  logLevel.SelectionChangeCommitted+=(s,e)=>{try{RenderLogView();Directory.CreateDirectory(Path.GetDirectoryName(levelFile));File.WriteAllText(levelFile,(string)logLevel.SelectedItem,new System.Text.UTF8Encoding(false));}catch(Exception ex){Error("Cannot save TUN log level: "+ex.Message);}};
  recoverTop=B("Recover",540,14,120,StartRecover);bridge=B("Elevated Check",670,14,135,()=>Begin("preflight_admin",Json.Map(),"preflight"));rescan=B("Rescan",815,14,120,()=>Begin("preflight",Json.Map(),"preflight"));
  network=L("Scanning local adapters and default routes...",24,52,912,38);
  baseLabel=L("Connection string (interconn://...) or HTTPS API base URL",24,94,540,22);api=I(24,118,912);
  tokenLabel=L("Device token (leave blank for connection strings; shared by Forward and WireGuard)",24,154,912,22);token=I(24,178,912);token.UseSystemPasswordChar=true;
  adopt=new CheckBox{Text="Adopt previously registered Windows services (requires elevation)"};adopt.SetBounds(24,214,520,28);Controls.Add(adopt);adopt.Visible=false;
  next=B("Connect ->",776,212,160,()=>Begin("connect",Json.Map("base",api.Text,"token",token.Text),"connect"));next.Enabled=false;
  summary=L("Mixed HTTP/SOCKS5: Stopped  |  TUN Capture: Off (apps must configure a proxy)",24,252,912,42);summary.Font=new Font(Font.FontFamily,9.5f,FontStyle.Bold);
  L("Profile:",24,298,220,20);L("Uplink (auto-selected only when uniquely verified):",260,298,380,20);
  profile=C(24,320,220);uplink=C(260,320,380);
  tunCheck=new CheckBox{Text="Enable TUN System Capture (requires UAC)",AutoSize=false};tunCheck.SetBounds(656,320,280,28);Controls.Add(tunCheck);
  tunHint=L("TUN capture is OFF - apps must configure the HTTP/SOCKS5 proxy below.",24,352,912,22);tunHint.ForeColor=Color.FromArgb(70,85,105);
  mixedLabel=L("HTTP / SOCKS5 Mixed Listener (always active when Forward runs; LAN sharing requires explicit opt-in):",24,378,912,22);mixedLabel.Font=new Font(Font.FontFamily,9.5f,FontStyle.Bold);
  L("Listen IP:",24,405,68,22);listenAddr=I(94,402,130);listenAddr.Text="127.0.0.1";
  L("Port (0=auto):",234,405,94,22);listenPort=I(330,402,72);listenPort.Text="10808";
  allowLan=new CheckBox{Text="Allow LAN sharing (non-loopback)"};allowLan.SetBounds(416,404,240,26);Controls.Add(allowLan);
  authReq=new CheckBox{Text="Require proxy auth",Checked=false};authReq.SetBounds(664,404,150,26);Controls.Add(authReq);
  copy=B("Copy Proxy URL",818,400,118,()=>{if(dirty){MessageBox.Show(this,"Apply Settings before copying the active proxy URL.","Unapplied settings");return;}Begin("control",Json.Map("op","proxy_access"),"proxy");});
  L("Username:",24,440,70,22);proxyUser=I(94,437,150);proxyUser.Text="interconn";
  L("Password (blank = auto/keep; never logged):",256,440,285,22);proxyPass=I(544,437,264);proxyPass.UseSystemPasswordChar=true;
  B("Local defaults",814,435,122,()=>{allowLan.Checked=false;authReq.Checked=false;listenAddr.Text="127.0.0.1";listenPort.Text="10808";proxyPass.Clear();dirty=true;SaveDraft();detail.Text="Local defaults selected: 127.0.0.1:10808, no authentication. Click Apply Settings (or Start for a new instance).";});
  enable=B("Start interconn-client",24,476,178,()=>{if(installed&&!connected)Control("start");else Begin("install",InstallPayload(),"install");});
  forward=B("Stop Forward (Keep WG)",210,476,178,()=>Control("stop_forward"));
  wg=B("Start WG",396,476,154,()=>{if(!wgRunning||Confirm("Stopping WireGuard will stop Forward first and interrupt intranet connections. Continue?"))Control(wgRunning?"stop_wg":"start_wg");});
  allStop=B("Stop All",558,476,110,()=>Control("stop_all"));
  apply=B("Apply Settings",676,476,130,()=>Begin("control",ConfigurePayload(),"changed"));
  cancel=B("Cancel Scan",814,476,122,CancelProbe);cancel.Enabled=false;
  L("Selector Group:",24,518,220,20);L("Active Node:",260,518,400,20);
  group=C(24,540,220);member=C(260,540,676);
  detail=I(24,578,912);detail.Height=210;detail.Multiline=true;detail.ReadOnly=true;detail.ScrollBars=ScrollBars.Vertical;detail.Font=new Font("Consolas",9.0f);
  retry=B("Retry",24,802,90,RetryLast);
  recover=B("Recover",122,802,102,StartRecover);
  export=B("Export Diagnostics",232,802,144,Export);
  settings=B("Change Credentials",384,802,148,()=>{connected=false;CredentialsVisible(true);next.Enabled=uplink.SelectedIndex>=0;enable.Enabled=false;});
  upgrade=B("Verify Files",540,802,106,()=>Begin(serviceMode?"upgrade":"preflight",Json.Map(),serviceMode?"install":"preflight"));
  remove=B("Clear Credentials",654,802,132,()=>{if(serviceMode){if(Confirm("Remove interconn-client Windows services and protected credentials?"))Begin("remove",Json.Map(),"removed");}else if(Confirm("Stop this portable instance and clear saved credentials in this folder? Preferences are kept; Windows services are not touched.")){Begin("forget",Json.Map(),"clear-portable");}});
  services=new CheckBox{Text="Service Mode (Opt-In)"};services.SetBounds(796,804,150,30);Controls.Add(services);
  services.CheckedChanged+=(s,e)=>{if(session!=null&&session.EverConnected){services.Checked=false;Error("Stop and close this portable session before switching to Service Mode; existing services were not modified.");return;}serviceMode=services.Checked;adopt.Visible=serviceMode;installed=connected=false;CredentialsVisible(true);Begin("preflight",Json.Map(),"preflight");};
  mutating.AddRange(new Control[]{next,bridge,recoverTop,recover,enable,forward,wg,allStop,apply,settings,upgrade,remove,copy,profile,uplink,tunCheck,listenAddr,listenPort,allowLan,authReq,proxyUser,proxyPass,group,member,adopt,api,token,services});
  foreach(var c in new Control[]{profile,uplink,enable,forward,wg,allStop,apply,group,member,settings,copy})c.Enabled=false;
  foreach(var c in new Control[]{profile,uplink})((ComboBox)c).SelectedIndexChanged+=(s,e)=>{if(!suppress)dirty=true;};
  tunCheck.CheckedChanged+=(s,e)=>{UpdateTunHint();if(!suppress){dirty=true;SaveDraft();}};
  allowLan.CheckedChanged+=(s,e)=>{
   if(!suppress){
    if(allowLan.Checked){if(listenAddr.Text.Trim()==""||listenAddr.Text.Trim()=="127.0.0.1")listenAddr.Text="0.0.0.0";authReq.Checked=true;}
    else{if(listenAddr.Text.Trim()=="0.0.0.0")listenAddr.Text="127.0.0.1";}
    dirty=true;SaveDraft();
   }
  };
  authReq.CheckedChanged+=(s,e)=>{
   if(!suppress){
    if(allowLan.Checked&&!authReq.Checked){authReq.Checked=true;Error("LAN sharing requires proxy authentication (username and password).");return;}
    dirty=true;SaveDraft();
   }
  };
  foreach(var tb in new[]{listenAddr,listenPort,proxyUser})tb.TextChanged+=(s,e)=>{if(!suppress)dirty=true;};
  foreach(var tb in new[]{listenAddr,listenPort,proxyUser})tb.Leave+=(s,e)=>{if(!suppress&&dirty)SaveDraft();};
  proxyPass.TextChanged+=(s,e)=>{if(!suppress)dirty=true;};
  group.SelectedIndexChanged+=(s,e)=>{if(!suppress){suppress=true;RenderMembers();suppress=false;}};
  member.SelectionChangeCommitted+=(s,e)=>{if(!suppress&&member.SelectedIndex>=0&&group.SelectedIndex>=0){object g=Json.Get(Json.Get(nodes,"groups"),Convert.ToString(group.SelectedItem));var choices=Json.Arr(Json.Get(g,"members"));Begin("control",Json.Map("op","select","group",Convert.ToString(group.SelectedItem),"member",choices[member.SelectedIndex]),"select");}};
  uplink.SelectionChangeCommitted+=(s,e)=>{next.Enabled=job==null&&uplink.SelectedIndex>=0;detail.Text="Selected uplink: "+uplink.Text+"\r\nResult: Not applied yet; network settings unchanged.\r\nNext step: "+(installed?"Click 'Apply Settings' to activate this uplink.":"Enter your server URL/connection string and device token, then click 'Connect ->'.");};
  timer.Tick+=(s,e)=>TickWorker();Shown+=(s,e)=>{LoadDraft();UpdateTunHint();timer.Start();Begin("preflight",Json.Map(),"preflight");};
  api.Leave+=(s,e)=>SaveDraft();profile.SelectionChangeCommitted+=(s,e)=>SaveDraft();
  FormClosing+=async (s,e)=>{
   if(closing){e.Cancel=!closeReady;return;}
   if(transitioning||(job!=null&&!job.ReadOnly)){e.Cancel=true;Error("An operation is still running; wait for a bounded result before closing.");return;}
   CancelProbe();timer.Stop();SaveDraft();
   if(session!=null){
    e.Cancel=true;closing=true;network.Text="Stopping portable Forward / WireGuard and restoring owned routes...";
    try{
     var owner=session;
     await System.Threading.Tasks.Task.Run(()=>owner.Dispose());
     session=null;
     ClearRuntimeStateFile();
     closeReady=true;Close();
    }catch(Exception ex){closing=false;timer.Start();Error(ex.Message);}
   }
  };
 }
 void UpdateTunHint(){
  if(tunCheck.Checked){
   tunHint.Text="TUN capture is ON - system traffic is captured AND the HTTP/SOCKS5 mixed listener remains active simultaneously.";
   tunHint.ForeColor=Color.FromArgb(20,90,50);
  }else{
   tunHint.Text="TUN capture is OFF - apps must configure a proxy using the HTTP/SOCKS5 mixed listener below.";
   tunHint.ForeColor=Color.FromArgb(70,85,105);
  }
 }
 Label L(string text,int x,int y,int w,int h){var c=new Label{Text=text};c.SetBounds(x,y,w,h);Controls.Add(c);return c;}
 TextBox I(int x,int y,int w){var c=new TextBox();c.SetBounds(x,y,w,26);Controls.Add(c);return c;}
 ComboBox C(int x,int y,int w){var c=new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList};c.SetBounds(x,y,w,28);Controls.Add(c);return c;}
 Button B(string text,int x,int y,int w,Action fn){var c=new Button{Text=text};c.SetBounds(x,y,w,32);c.Click+=(s,e)=>{try{fn();}catch(Exception ex){Error(ex.Message);}};Controls.Add(c);return c;}
 bool Confirm(string s){return MessageBox.Show(this,s,"interconn-client",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)==DialogResult.Yes;}
 void HighlightRecover(bool alert){
  Color bg=alert?Color.FromArgb(255,232,214):SystemColors.Control;
  Color fg=alert?Color.DarkRed:SystemColors.ControlText;
  recoverTop.BackColor=recover.BackColor=bg;
  recoverTop.ForeColor=recover.ForeColor=fg;
 }
 void Error(string s){pollPaused=true;detail.ForeColor=Color.Firebrick;detail.Text="Failed: "+s;}
 void TaskError(string kind,string s){
  journal.Write("ERROR","gui","operation.failed",kind,DateTime.UtcNow);
  resumeAfterConfigure=false;
  if(kind=="preflight"){preflight=null;next.Enabled=false;bridge.Enabled=true;network.Text="Preflight failed; click 'Rescan' or 'Recover'.";}
  Error(kind=="install"?"Start interconn-client: "+s:s);
  if(kind=="install" && s.IndexOf("API response",StringComparison.Ordinal)>=0 && s.Contains(", HTTP 200, ")){var match=System.Text.RegularExpressions.Regex.Match(s,@"API response (?:read timed out|read failed|connection interrupted before EOF): GET profiles(?:/[a-z0-9/-]+)?, HTTP 200, [0-9]+ bytes received, [0-9]+ ms elapsed");if(match.Success)lastApiReadFailure=match.Value;detail.Text+="\r\nClick Retry to repeat Start with the same settings.";}
 }
 void CredentialsVisible(bool visible){foreach(var c in new Control[]{api,token,baseLabel,tokenLabel,next})c.Visible=visible;adopt.Visible=visible&&serviceMode;}
 object MixedConfig(){
  string normAddr,normUser;int port;
  string err=PortablePipePolicy.ValidateMixedListenerInputs(listenAddr.Text,listenPort.Text,allowLan.Checked,authReq.Checked,proxyUser.Text,proxyPass.Text,out normAddr,out port,out normUser);
  if(!String.IsNullOrEmpty(err))throw new InvalidOperationException(err);
  return Json.Map("listen_addr",normAddr,"port",port,"allow_lan",allowLan.Checked,"username",normUser,"auth_required",authReq.Checked);
 }
 object Prefs(){
  var choices=Json.Arr(Json.Get(Json.Get(preflight,"topology"),"candidates"));
  if(uplink.SelectedIndex<0||uplink.SelectedIndex>=choices.Length)throw new InvalidOperationException("Select one trusted, usable uplink");
  if(profile.SelectedIndex<0)throw new InvalidOperationException("Select a routing profile");
  bool tun=tunCheck.Checked;
  return Json.Map("profile",Convert.ToString(profile.SelectedItem),"mode",tun?"capture":"proxy","tun_capture",tun,"uplink",Json.Text(choices[uplink.SelectedIndex],"name"),"mixed",MixedConfig());
 }
 object InstallPayload(){
  return Json.Map("base",api.Text,"token",token.Text,"preferences",Prefs(),"proxy_password",proxyPass.Text.Trim(),"adopt_legacy",adopt.Checked);
 }
 object ConfigurePayload(){
  var map=Json.Map("op","configure","preferences",Prefs());
  string pw=proxyPass.Text.Trim();
  if(pw.Length>0)map["proxy_password"]=pw;
  return map;
 }
 void Control(string op){Begin("control",Json.Map("op",op),"changed");}
 void RetryLast(){
  if(lastAction!=null)Begin(lastAction,lastPayload,lastKind);
  else if(installed)Begin("control",Json.Map("op","status"),"status");
  else Begin("preflight",Json.Map(),"preflight");
 }
 void StartRecover(){
  if(serviceMode){Begin("recover",Json.Map(),"changed");return;}
  string preview;
  if(lastRecovery!=null){
   var items=Json.Arr(Json.Get(lastRecovery,"items")).Select(x=>Json.Text(x,"label")).ToArray();
   preview=PortablePipePolicy.FormatRecoveryPreview(Json.Yes(lastRecovery,"needed"),Json.Yes(lastRecovery,"foreign_ignored"),Json.Yes(lastRecovery,"requires_elevation"),Json.Text(lastRecovery,"summary"),items,Json.Text(lastRecovery,"preserves"));
  }else{
   preview="Recover inspects this portable folder's runtime-state.json without using the broker pipe, stops only verified leftover processes or capture adapters owned by this folder, clears the crash marker, and preserves preferences and credentials. Other folders and unrelated WireGuard/adapters/routes are never modified.";
  }
  if(!Confirm(preview+"\r\n\r\nRun Recover now?"))return;
  if(session!=null){session.DisposeBroken();session=null;}
  Begin("recover",Json.Map(),"recover");
 }
 Dictionary<Control,bool> saved;
 async void Begin(string action,object payload,string kind){if(kind!="status"&&kind!="nodes"&&job!=null&&(job.Kind=="status"||job.Kind=="nodes")){while(job!=null&&(job.Kind=="status"||job.Kind=="nodes")&&!closing)await System.Threading.Tasks.Task.Delay(50);if(closing)return;}if(job!=null||transitioning)return;transitioning=true;if(kind!="nodes"&&kind!="status"){lastAction=action;lastPayload=payload;lastKind=kind;}pollPaused=false;
  try{
   if(!serviceMode&&(action=="install"||action=="control"||action=="forget")){
    string op=Json.Text(payload,"op");bool starts=action=="install"||op=="start"||op=="start_wg"||op=="configure";
    object prefs=action=="install"||op=="configure"?Json.Get(payload,"preferences"):PrefsOrNull();
    bool tun=Json.Yes(prefs,"tun_capture")||Json.Text(prefs,"mode")=="capture";
    bool elevate=starts&&(wgConfigured||op=="start_wg"||tun);
    if(session!=null&&!session.CanReuse){session.DisposeBroken();session=null;}
    if(session!=null&&elevate&&!session.Elevated){
     if(!Confirm("This operation requires UAC elevation; this portable session will stop briefly and start an elevated broker for this folder only (no Windows service installed). Continue?"))return;
     resumeAfterConfigure=op=="configure"&&forwardRunning;Enabled=false;
     try{var previous=session;await System.Threading.Tasks.Task.Run(()=>previous.Dispose());session=null;ClearRuntimeStateFile();}finally{Enabled=true;}
    }
    if(session==null){session=new PortableSession(exe,elevate);RecordBrokerStart(session);}
    job=new Worker(session,action,payload,kind);
    if(action=="install"||op=="configure")job.Stage="Validating uplink path and applying settings";
   }else if(!serviceMode&&action=="preflight_admin"){
    probeSession=new PortableSession(exe,true,true);job=new Worker(probeSession,"preflight",Json.Map(),kind);
   }else job=new Worker(exe,action,payload,kind,serviceMode);
   if(kind=="status"||kind=="nodes")return;
   saved=mutating.ToDictionary(x=>x,x=>x.Enabled);foreach(var c in mutating)c.Enabled=false;cancel.Enabled=job.ReadOnly;retry.Enabled=rescan.Enabled=false;UseWaitCursor=true;detail.ForeColor=Color.FromArgb(45,55,70);detail.Text="Working ("+job.CurrentStage()+")...";
  }catch(Exception e){job=null;TaskError(kind,"Failed to start background task: "+e.Message);}finally{transitioning=false;}
 }
 void End(Worker w){if(w.Kind!="preflight"&&w.Kind!="status"&&w.Kind!="nodes")network.Text="Operation finished; see log below.";w.Dispose();job=null;if(w.Kind=="status"||w.Kind=="nodes")return;if(probeSession!=null){var temp=probeSession;probeSession=null;System.Threading.Tasks.Task.Run(()=>{try{temp.Dispose();}catch{}});}UseWaitCursor=false;cancel.Enabled=false;retry.Enabled=rescan.Enabled=true;if(saved!=null)foreach(var kv in saved)kv.Key.Enabled=kv.Value;saved=null;}
 void CancelProbe(){if(job==null||!job.ReadOnly)return;var w=job;End(w);preflight=null;next.Enabled=false;network.Text="Preflight canceled; no network changes were made.";Error("Preflight canceled. Impact: no network changes.");}
 void TickWorker(){try{
  if(job==null){
   if(!serviceMode&&session!=null&&!session.CanReuse){
    session.DisposeBroken();session=null;HighlightRecover(true);
    Error("Portable broker exited or its control pipe broke. Click 'Recover' to inspect/clean this folder's state, or click 'Retry' to start a fresh broker.");
    return;
   }
   if(installed&&!pollPaused&&!api.Visible&&(DateTime.UtcNow-lastPoll).TotalSeconds>8){lastPoll=DateTime.UtcNow;Begin("control",Json.Map("op","status"),"status");}
   return;
  }
  var w=job;string state=w.WaitState();if(w.Kind=="preflight")network.Text="Preflight: "+w.CurrentStage()+" - "+(int)w.Clock.Elapsed.TotalSeconds+" / "+(w.ReadOnly?90:300)+" s";
  if(w.Kind!="preflight"&&w.Kind!="status"&&w.Kind!="nodes")network.Text=w.CurrentStage()+" - "+(int)w.Clock.Elapsed.TotalSeconds+" / 300 s";
  if(state=="running"||state=="draining")return;
  if(state!="ready"){
   string stage=w.CurrentStage();End(w);
   if(w.IsPipeSession&&session!=null&&!session.CanReuse){session.DisposeBroken();session=null;HighlightRecover(true);}
   TaskError(w.Kind,"Stopped waiting ("+state+") at stage: "+stage+". Click 'Recover' to inspect/clean owned leftovers or 'Retry' to try again.");
   return;
  }
  string output;try{output=w.Output.GetAwaiter().GetResult();}catch(Exception e){
   string stage=w.CurrentStage();End(w);
   if(w.IsPipeSession&&session!=null&&!session.CanReuse){session.DisposeBroken();session=null;HighlightRecover(true);}
   TaskError(w.Kind,PortablePipePolicy.FormatTransportError(w.IsPipeSession,stage,e.Message));
   return;
  }
  End(w);object reply;try{reply=Json.Read(output);}catch{TaskError(w.Kind,PortablePipePolicy.FormatInvalidJsonError(w.IsPipeSession));return;}
  Store(Json.Get(reply,"storage"));
  SaveRuntimeState(Json.Get(reply,"instance_state"));
  if(!Json.Yes(reply,"ok")){
   string errText=Json.Text(reply,"error");
   if(errText.IndexOf("Recover",StringComparison.OrdinalIgnoreCase)>=0)HighlightRecover(true);
   TaskError(w.Kind,errText);
   return;
  }
  Complete(w,Json.Get(reply,"value"));
 }catch(Exception e){string kind=job==null?"unknown":job.Kind;if(job!=null)End(job);TaskError(kind,"Background monitor error: "+e.Message);}}
 void Complete(Worker w,object v){if(w.Kind!="status"&&w.Kind!="nodes"){detail.ForeColor=Color.FromArgb(45,55,70);detail.Text=(v is string&&(string)v!="")?(string)v:"Operation completed.";}
  switch(w.Kind){
   case "preflight":{
    preflight=v;installed=Json.Yes(v,"installed");lastRecovery=Json.Get(v,"recovery");
    var top=Json.Get(v,"topology");var choices=Json.Arr(Json.Get(top,"candidates"));
    suppress=true;uplink.Items.Clear();
    foreach(var c in choices)uplink.Items.Add(Json.Text(c,"name")+" [IPv4:"+(Json.Yes(c,"ipv4")?"OK":"N/A")+", IPv6:"+(Json.Yes(c,"ipv6")?"OK":"N/A")+"] "+(Json.Yes(c,"manual")?"[Manual selection]":"<- "+String.Join(",",Json.Arr(Json.Get(c,"carrier")))));
    uplink.SelectedIndex=choices.Length==1&&!Json.Yes(choices[0],"manual")?0:-1;suppress=false;
    uplink.Enabled=choices.Length>0;next.Enabled=uplink.SelectedIndex>=0;
    network.Text=choices.Length==0?"No usable uplink found.":uplink.SelectedIndex>=0?"Preflight ready: auto-selected uplink "+Json.Text(choices[0],"name")+".":"Preflight ready: found "+choices.Length+" uplink(s); choose one below.";
    var p=Json.Get(top,"probe");
    var lines=new List<string>{(w.Action=="preflight_admin"?"Elevated preflight complete":"Preflight complete")+" (admin="+Json.Text(p,"elevated")+", method="+Json.Text(p,"hyperv")+"): "+choices.Length+" usable uplink(s)."};
    foreach(var c in choices){
     string f4=Json.Yes(c,"ipv4")?"IPv4 usable (address + default route + socket bind OK)":(Json.Text(c,"ipv4_bind_error")!=""?"IPv4 socket bind failed ("+Json.Text(c,"ipv4_bind_error")+")":"IPv4 no default route");
     string f6=Json.Yes(c,"ipv6")?"IPv6 usable (address + default route + socket bind OK)":(Json.Text(c,"ipv6_bind_error")!=""?"IPv6 socket bind failed ("+Json.Text(c,"ipv6_bind_error")+")":"IPv6 no default route");
     string note=Json.Yes(c,"manual")?"; lower physical member not reported ("+Json.Text(c,"association_reason")+"), requires manual selection and pre-start path probe.":"; lower physical carrier: "+String.Join(",",Json.Arr(Json.Get(c,"carrier")))+".";
     lines.Add("Usable uplink "+Json.Text(c,"name")+" [ifIndex "+Json.Text(c,"index")+"]: "+f4+"; "+f6+note);
    }
    foreach(var r in Json.Arr(Json.Get(top,"warnings")))lines.Add("Warning: "+Convert.ToString(r));
    foreach(var r in Json.Arr(Json.Get(top,"rejected")))lines.Add("Excluded "+Json.Text(r,"name")+" [ifIndex "+Json.Text(r,"index")+"]: "+Json.Text(r,"reason"));
    if(Json.Text(v,"credential_warning")!="")lines.Add("Credential status: "+Json.Text(v,"credential_warning"));
    bool recNeeded=lastRecovery!=null&&Json.Yes(lastRecovery,"needed");
    HighlightRecover(recNeeded);
    if(lastRecovery!=null&&(recNeeded||Json.Yes(lastRecovery,"foreign_ignored"))){
     var items=Json.Arr(Json.Get(lastRecovery,"items")).Select(x=>Json.Text(x,"label")).ToArray();
     lines.Add("");
     lines.Add("=== Crash / Leftover Detection ===");
     lines.Add(PortablePipePolicy.FormatRecoveryPreview(recNeeded,Json.Yes(lastRecovery,"foreign_ignored"),Json.Yes(lastRecovery,"requires_elevation"),Json.Text(lastRecovery,"summary"),items,Json.Text(lastRecovery,"preserves")));
    }
    if(!Json.Yes(v,"active_capture")&&(Json.Arr(Json.Get(top,"stale")).Length>0||Json.Arr(Json.Get(top,"collision")).Length>0)){
     tunCheck.Checked=false;UpdateTunHint();
     lines.Add("Collision: detected an existing capture adapter or capture address range; TUN capture was turned OFF (mixed HTTP/SOCKS5 proxy remains available). Next step: click 'Recover' or run with TUN off.");
    }
    lines.Add(choices.Length==0?"Impact: no usable uplink is available; cannot start. Next step: verify network connectivity and click 'Rescan'.":recNeeded?"Next step: click 'Recover' to clean leftover owned state from this folder before starting.":uplink.SelectedIndex>=0?"Next step: enter server URL / connection string and device token, then click 'Connect ->'.":"Next step: select an uplink in the dropdown above, then enter server URL and device token.");
    detail.Text=String.Join("\r\n",lines);
    bridge.Enabled=!Json.Yes(p,"elevated");
    if(installed&&!recNeeded)Begin("control",Json.Map("op","status"),"status");
    break;
   }
   case "recover":{
    var cleaned=Json.Arr(Json.Get(v,"cleaned")).Select(x=>Convert.ToString(x)).ToArray();
    var remaining=Json.Arr(Json.Get(v,"remaining")).Select(x=>Convert.ToString(x)).ToArray();
    bool ready=Json.Yes(v,"ready_to_start");
    HighlightRecover(!ready);
    detail.ForeColor=ready?Color.FromArgb(20,90,50):Color.Firebrick;
    detail.Text=PortablePipePolicy.FormatRecoveryResult(cleaned,remaining,Json.Text(v,"preserved"),ready,Json.Text(v,"summary"));
    if(ready)Begin("preflight",Json.Map(),"preflight");
    break;
   }
   case "connect":{
    connected=true;wgConfigured=Json.Yes(v,"wg");profile.Items.Clear();
    foreach(var p in Json.Arr(Json.Get(v,"profiles")))if(Json.Text(p,"status")=="ready")profile.Items.Add(Json.Text(p,"key"));
    if(profile.Items.Count==0)throw new InvalidOperationException("No profile is ready yet; retry in a moment");
    profile.SelectedIndex=0;if(profile.Items.Contains("blacklist-full"))profile.SelectedItem="blacklist-full";if(profile.Items.Contains(draftProfile))profile.SelectedItem=draftProfile;
    summary.Text=PortablePipePolicy.FormatStatusSummary(false,listenAddr.Text,0,allowLan.Checked,authReq.Checked,tunCheck.Checked,false,wgConfigured,"Stopped",Json.Text(v,"device"));
    profile.Enabled=uplink.Enabled=enable.Enabled=true;next.Enabled=false;
    detail.Text="Connected to server (Device: "+Json.Text(v,"device")+", WG: "+(Json.Yes(v,"wg")?"configured (shared credentials)":"not configured")+", ready profiles: "+profile.Items.Count+").\r\nNext step: review profile, uplink, mixed HTTP/SOCKS5 listener settings, and TUN capture toggle, then click 'Start interconn-client'.";
    break;
   }
   case "install":{
    connected=false;token.Clear();proxyPass.Clear();dirty=false;HighlightRecover(false);
    Begin("control",Json.Map("op","status"),"status");
    break;
   }
   case "clear-portable":{
    if(File.Exists(Data("session.json")))File.Delete(Data("session.json"));
    installed=connected=false;CredentialsVisible(true);token.Clear();proxyPass.Clear();
    Begin("preflight",Json.Map(),"preflight");
    break;
   }
   case "removed":{
    installed=connected=false;CredentialsVisible(true);next.Enabled=uplink.SelectedIndex>=0;
    detail.Text="Windows services and protected credentials removed.\r\nNext step: re-enter server URL and device token if you want to enable again.";
    break;
   }
   case "status":{
    Dashboard(v);
    if(Json.Text(v,"forward")=="Running"&&nodes==null)Begin("control",Json.Map("op","nodes"),"nodes");
    else if(Json.Text(v,"forward")!="Running"){nodes=null;group.Items.Clear();member.Items.Clear();}
    break;
   }
   case "nodes":case "select":{
    RenderNodes(v);
    if(w.Kind=="select")detail.Text="Node switched and verified by read-back.";
    break;
   }
   case "proxy":{
    Clipboard.SetText(Json.Text(v,"socks")+"\r\n"+Json.Text(v,"http"));
    string lanNote=Json.Yes(v,"allow_lan")?" (LAN sharing ON on "+Json.Text(v,"listen_addr")+":"+Json.Num(v,"port")+")":" (loopback only)";
    detail.Text="Copied HTTP and SOCKS5 proxy URLs to clipboard"+lanNote+". Password is not written to logs.";
    break;
   }
   default:{
    nodes=null;proxyPass.Clear();dirty=false;
    if(resumeAfterConfigure){resumeAfterConfigure=false;Control("start");break;}
    Begin("control",Json.Map("op","status"),"status");
    break;
   }
  }
 }
 void Dashboard(object v){
  installed=true;forwardRunning=Json.Text(v,"forward")=="Running";wgConfigured=Json.Yes(v,"wg_configured");
  title.Text=serviceMode?"interconn-client / Windows Service":"interconn-client / Portable";
  var p=Json.Get(v,"preferences");var m=Json.Get(p,"mixed");
  bool tunEnabled=Json.Get(v,"tun_enabled") is bool?Json.Yes(v,"tun_enabled"):(Json.Yes(p,"tun_capture")||Json.Text(p,"mode")=="capture");
  bool tunRunning=Json.Get(v,"tun_running") is bool?Json.Yes(v,"tun_running"):(forwardRunning&&tunEnabled);
  bool mixedRunning=Json.Get(v,"mixed_running") is bool?Json.Yes(v,"mixed_running"):forwardRunning;
  string laddr=Json.Text(v,"listen_addr");if(String.IsNullOrEmpty(laddr))laddr=Json.Text(m,"listen_addr");if(String.IsNullOrEmpty(laddr))laddr="127.0.0.1";
  int lport=Json.Num(v,"port",Json.Num(m,"port",0));
  bool lan=Json.Get(v,"allow_lan") is bool?Json.Yes(v,"allow_lan"):Json.Yes(m,"allow_lan");
  bool auth=Json.Get(v,"auth_required") is bool?Json.Yes(v,"auth_required"):(Json.Get(m,"auth_required") is bool?Json.Yes(m,"auth_required"):true);
  summary.Text=PortablePipePolicy.FormatStatusSummary(mixedRunning,laddr,lport,lan,auth,tunEnabled,tunRunning,wgConfigured,Json.Text(v,"wg"),Json.Text(v,"device"));
  suppress=true;
  if(profile.Items.Count==0)profile.Items.AddRange(new object[]{"global-full","global-proxyonly","blacklist-full","blacklist-proxyonly","whitelist-full","whitelist-proxyonly"});
  if(!dirty){
   profile.SelectedItem=Json.Text(p,"profile");
   tunCheck.Checked=tunEnabled;UpdateTunHint();
   listenAddr.Text=laddr;
   listenPort.Text=Json.Num(m,"port",lport).ToString();
   allowLan.Checked=lan;
   authReq.Checked=auth;
   string u=Json.Text(v,"username");if(String.IsNullOrEmpty(u))u=Json.Text(m,"username");if(!String.IsNullOrEmpty(u))proxyUser.Text=u;
   var choices=Json.Arr(Json.Get(Json.Get(preflight,"topology"),"candidates"));
   for(int i=0;i<choices.Length;i++)if(Json.Text(choices[i],"name")==Json.Text(p,"uplink"))uplink.SelectedIndex=i;
  }
  suppress=false;
  foreach(var c in new Control[]{profile,uplink,enable,forward,wg,allStop,apply,group,member,settings,copy})c.Enabled=true;
  wg.Visible=Json.Yes(v,"wg_configured");wgRunning=Json.Text(v,"wg")=="Running";wg.Text=wgRunning?"Stop WG (Stops Forward)":"Start WG";
  enable.Text="Start Forward";CredentialsVisible(false);
  cachedLogStatus=v;RenderLogView();
 }
 object cachedLogStatus;
 void RenderLogView(){
  object v=cachedLogStatus;if(v==null)return;
  tunEvents=Json.Text(v,"tun_events")??"";string display=Json.Text(v,"path_probe");
  int pid=Json.Num(v,"log_pid");if(pid!=logPid){lastLogSeq=0;logPid=pid;}
  var recent=new List<string>();
  foreach(var item in Json.Arr(Json.Get(v,"log_events"))){
   long seq=Convert.ToInt64(Json.Get(item,"seq"));
   string level=Json.Text(item,"level"),comp=Json.Text(item,"component"),name=Json.Text(item,"event"),msg=Json.Text(item,"message");
   DateTime stamp=DateTimeOffset.FromUnixTimeMilliseconds(Convert.ToInt64(Json.Get(item,"ms"))).UtcDateTime;
   if(seq>lastLogSeq){
    if(seq>lastLogSeq+1)journal.Write("WARN","logging","buffer.gap",(seq-lastLogSeq-1)+" events no longer retained",stamp);
    journal.Write(level,comp,name,msg,stamp);lastLogSeq=seq;
   }
   if((string)logLevel.SelectedItem!="Off" && NLog.LogLevel.FromString(level).Ordinal>=NLog.LogLevel.FromString((string)logLevel.SelectedItem).Ordinal)recent.Add(stamp.ToString("HH:mm:ss.fff")+"Z "+level+" "+comp+" "+name+" "+msg);
  }
  tunEvents+="\r\n"+String.Join("\r\n",recent);
  display+="\r\n"+String.Join("\r\n",recent);
  if(!String.IsNullOrEmpty(display)&&detail.Text!=display){detail.Text=display;detail.SelectionStart=detail.TextLength;detail.ScrollToCaret();}
  if(Json.Text(v,"forward")=="Stopped"&&!String.IsNullOrEmpty(Json.Text(v,"forward_error")))detail.Text=Json.Text(v,"forward_error");
 }
 void RenderNodes(object v){string keep=Convert.ToString(group.SelectedItem);suppress=true;nodes=v;group.Items.Clear();member.Items.Clear();foreach(var k in Json.Obj(Json.Get(v,"groups")).Keys)group.Items.Add(k);if(group.Items.Count>0){group.SelectedIndex=0;if(group.Items.Contains(keep))group.SelectedItem=keep;RenderMembers();}suppress=false;}
 string MemberText(object m){var labels=new List<string>();var seen=new HashSet<string>();for(int depth=0;depth<32;depth++){string n=Json.Text(m,"node");if(n!=""){var name=Json.Text(Json.Get(nodes,"names"),n);labels.Add(name==""?n:name);break;}string g=Json.Text(m,"group");if(g==""||!seen.Add(g))break;labels.Add("Group: "+g);m=Json.Get(Json.Get(Json.Get(nodes,"groups"),g),"selected");}return String.Join(" -> ",labels);}
 void RenderMembers(){member.Items.Clear();if(group.SelectedIndex<0)return;var g=Json.Get(Json.Get(nodes,"groups"),Convert.ToString(group.SelectedItem));object selected=Json.Get(g,"selected");int i=0,chosen=-1;foreach(var m in Json.Arr(Json.Get(g,"members"))){member.Items.Add(MemberText(m));if(Json.Codec.Serialize(m)==Json.Codec.Serialize(selected))chosen=i;i++;}member.SelectedIndex=chosen;}
 string Data(string name){string path=PortableLayout.Data(exe,name);Directory.CreateDirectory(Path.GetDirectoryName(path));return path;}
 void Atomic(string name,object value){string dest=Data(name),temp=dest+"."+Guid.NewGuid().ToString("N")+".tmp";File.WriteAllText(temp,Json.Codec.Serialize(value),new System.Text.UTF8Encoding(false));if(File.Exists(dest))File.Replace(temp,dest,null);else File.Move(temp,dest);}
 void RecordBrokerStart(PortableSession s){
  if(serviceMode||s==null)return;
  try{
   Atomic("runtime-state.json",Json.Map(
    "schema",1,
    "root_dir",PortableLayout.Root(exe),
    "run_id",s.Nonce,
    "clean_exit",false,
    "broker",Json.Map("role","broker","pid",s.Process.Id,"create_time",s.BrokerCreateTime,"image",s.BrokerImage),
    "children",new object[0],
    "capture_adapter",null));
  }catch{}
 }
 void SaveRuntimeState(object state){
  if(serviceMode||state==null)return;
  try{
   if(Json.Yes(state,"clean_exit"))ClearRuntimeStateFile();
   else Atomic("runtime-state.json",state);
  }catch{}
 }
 void ClearRuntimeStateFile(){try{string p=Data("runtime-state.json");if(File.Exists(p))File.Delete(p);}catch{}}
 void Store(object storage){if(storage==null||serviceMode)return;Atomic("session.json",Json.Map("credential",Json.Text(storage,"credential")));Atomic("preferences.json",Json.Get(storage,"preferences"));}
 object PrefsOrNull(){try{return Prefs();}catch{return Json.Map("mode",tunCheck.Checked?"capture":"proxy","tun_capture",tunCheck.Checked);}}
 void SaveDraft(){
  try{
   string safe=PortableLayout.PreferenceBase(api.Text);
   if(safe==""&&File.Exists(Data("preferences.json")))safe=PortableLayout.PreferenceBase(Json.Text(Json.Read(File.ReadAllText(Data("preferences.json"))),"base"));
   int p;Int32.TryParse(listenPort.Text.Trim(),out p);
   // Never persist device token or proxy password in draft.json.
   Atomic("draft.json",Json.Map(
    "base",safe,
    "profile",Convert.ToString(profile.SelectedItem),
    "mode",tunCheck.Checked?"capture":"proxy",
    "tun_capture",tunCheck.Checked,
    "mixed",Json.Map("listen_addr",listenAddr.Text.Trim(),"port",p,"allow_lan",allowLan.Checked,"username",proxyUser.Text.Trim(),"auth_required",authReq.Checked)));
  }catch(Exception e){Error("Failed to save preferences draft: "+e.Message);}
 }
 void LoadDraft(){
  try{
   string p=Data("draft.json");if(!File.Exists(p))p=Data("preferences.json");
   if(File.Exists(p)){
    var d=Json.Read(File.ReadAllText(p));
    api.Text=Json.Text(d,"base");draftProfile=Json.Text(d,"profile");
    suppress=true;
    tunCheck.Checked=Json.Get(d,"tun_capture") is bool?Json.Yes(d,"tun_capture"):Json.Text(d,"mode")=="capture";
    var m=Json.Get(d,"mixed");
    if(m!=null){
     string la=Json.Text(m,"listen_addr");if(!String.IsNullOrEmpty(la))listenAddr.Text=la;
     listenPort.Text=Json.Num(m,"port",0).ToString();
     allowLan.Checked=Json.Yes(m,"allow_lan");
     if(Json.Get(m,"auth_required") is bool)authReq.Checked=Json.Yes(m,"auth_required");
     string u=Json.Text(m,"username");if(!String.IsNullOrEmpty(u))proxyUser.Text=u;
    }
    suppress=false;
   }
  }catch(Exception e){Error("Unable to read saved portable preferences: "+e.Message);}
 }
 void Export(){
  string dir=Path.Combine(Path.GetDirectoryName(exe),"data","diagnostics");Directory.CreateDirectory(dir);
  string path=Path.Combine(dir,"interconn-client-"+DateTime.UtcNow.ToString("yyyyMMdd-HHmmss")+".json");
  File.WriteAllText(path,Json.Codec.Serialize(Json.Map("topology",Json.Get(preflight,"topology"),"recovery",lastRecovery,"tun_log_level",logLevel.SelectedItem,"tun_events",tunEvents,"last_start_api_read_failure",lastApiReadFailure,"no_kill_switch",true)),new System.Text.UTF8Encoding(false));
  detail.Text="Exported topology and recovery diagnostics (credentials and proxy passwords excluded): "+path;
 }
}
}
