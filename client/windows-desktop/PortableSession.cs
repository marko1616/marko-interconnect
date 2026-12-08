using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
namespace MarkoDesktop {
// The GUI owns the exact child PID. Pipe identity is checked BEFORE transmitting credentials.
sealed class PortableSession:IDisposable {
 public readonly Process Process;
 public readonly bool Elevated;
 readonly string name;
 readonly object gate=new object();
 readonly StringBuilder stderr=new StringBuilder();
 readonly ManualResetEventSlim stderrDone=new ManualResetEventSlim(true);
 bool disposed,everConnected,connectFailed;
 volatile string stage="啟動便攜控制程序";

 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern SafeFileHandle CreateFile(string n,uint a,uint s,IntPtr sa,uint d,uint f,IntPtr t);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool CancelIoEx(SafeFileHandle h,IntPtr operation);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(SafeFileHandle h,out uint pid);

 public string CurrentStage { get { return stage; } }
 public bool EverConnected { get { lock(gate)return everConnected; } }
 public bool CanReuse {
  get {
   bool exited;
   try { exited=Process.HasExited; } catch { exited=true; }
   lock(gate)return PortablePipePolicy.CanReuseSession(disposed,exited,everConnected,connectFailed);
  }
 }

 public PortableSession(string exe,bool elevated,bool probe=false){
  string nonce=Guid.NewGuid().ToString("N");
  name=@"\\.\pipe\MarkoPortable-"+nonce+"-control";
  Elevated=elevated;
  string data=Path.Combine(Path.GetDirectoryName(exe),"data");
  Directory.CreateDirectory(data);
  using(var f=new FileStream(Path.Combine(data,"runtime.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.ReadWrite)){}
  var info=new ProcessStartInfo(exe,(probe?"--portable-probe ":"--portable-broker ")+nonce+" "+WindowsIdentity.GetCurrent().User.Value+" "+System.Diagnostics.Process.GetCurrentProcess().Id){
   UseShellExecute=elevated,
   CreateNoWindow=!elevated
  };
  if(elevated){
   info.Verb="runas";
  }else{
   info.RedirectStandardError=true;
   info.StandardErrorEncoding=new UTF8Encoding(false);
  }
  Process=Process.Start(info);
  if(Process==null)throw new PortablePipeException("啟動便攜控制程序","未啟動便攜控制程序");
  if(!elevated){
   stderrDone.Reset();
   Process.ErrorDataReceived+=(s,e)=>{
    if(e.Data==null){stderrDone.Set();return;}
    lock(gate){if(stderr.Length<1024){if(stderr.Length>0)stderr.Append(' ');stderr.Append(e.Data);}}
   };
   Process.BeginErrorReadLine();
  }
 }

 string ReadStderr(){
  if(!Elevated)stderrDone.Wait(150);
  lock(gate)return stderr.ToString();
 }

 static string Win32Message(int code){
  try { return new Win32Exception(code).Message; } catch { return ""; }
 }

 static byte[] Exact(Stream f,int n,string stage){
  var b=new byte[n];int p=0,k;
  while(p<n&&(k=f.Read(b,p,n-p))>0)p+=k;
  if(p!=n)throw new PortablePipeException(stage,"便攜控制程序已中斷連線，沒有完整回覆（已讀 "+p+"/"+n+" 位元組）");
  return b;
 }

 sealed class Win32Transport:IPortablePipeTransport {
  readonly PortableSession owner;
  readonly int ioTimeoutMs;
  public Win32Transport(PortableSession owner,int ioTimeoutMs){this.owner=owner;this.ioTimeoutMs=ioTimeoutMs;}
  public bool BrokerHasExited { get { return owner.Process.HasExited; } }
  public int BrokerExitCode { get { return owner.Process.ExitCode; } }
  public int BrokerPid { get { return owner.Process.Id; } }
  public bool Elevated { get { return owner.Elevated; } }
  public string ReadBrokerStderr(){return owner.ReadStderr();}
  public int TryOpen(out object handle){
   SafeFileHandle h=CreateFile(owner.name,PortablePipePolicy.OperatorPipeAccess,0,IntPtr.Zero,3,PortablePipePolicy.PipeOpenFlags,IntPtr.Zero);
   if(!h.IsInvalid){handle=h;return 0;}
   int err=Marshal.GetLastWin32Error();
   h.Dispose();
   handle=null;
   return err;
  }
  public void CloseHandle(object handle){
   var h=handle as SafeFileHandle;
   if(h!=null)h.Dispose();
  }
  public int TryGetServerPid(object handle,out uint serverPid){
   var h=(SafeFileHandle)handle;
   if(GetNamedPipeServerProcessId(h,out serverPid))return 0;
   serverPid=0;
   return Marshal.GetLastWin32Error();
  }
  public byte[] Exchange(object handle,byte[] request,Action<string> onStage){
   var h=(SafeFileHandle)handle;
   bool timedOut=false;
   string currentStage="傳送便攜控制請求";
   using(var deadline=new Timer(_=>{timedOut=true;try{CancelIoEx(h,IntPtr.Zero);h.Dispose();}catch{}},null,ioTimeoutMs,Timeout.Infinite)){
    try{
     using(var f=new FileStream(h,FileAccess.ReadWrite,4096,true)){
      currentStage="傳送便攜控制請求";onStage(currentStage);
      f.Write(request,0,request.Length);f.Flush();
      currentStage="等待並讀取便攜控制回覆長度";onStage(currentStage);
      int n=BitConverter.ToInt32(Exact(f,4,currentStage),0);
      if(n<=0||n>65536)throw new PortablePipeException("驗證便攜控制回覆長度","便攜控制回覆大小無效（"+n+" 位元組）");
      currentStage="讀取便攜控制回覆內容";onStage(currentStage);
      return Exact(f,n,currentStage);
     }
    }catch(PortablePipeException){
     throw;
    }catch(Exception e){
     if(timedOut)throw new PortablePipeException(currentStage,"便攜控制請求逾時已取消（未記錄內容）");
     if(owner.Process.HasExited)
      throw new PortablePipeException(currentStage,PortablePipePolicy.DescribeBrokerExit(owner.Process.ExitCode,owner.ReadStderr()),null,owner.Process.ExitCode,e);
     var w32=e as Win32Exception ?? e.InnerException as Win32Exception;
     if(w32!=null)throw new PortablePipeException(currentStage,Win32Message(w32.NativeErrorCode),w32.NativeErrorCode,null,e);
     throw new PortablePipeException(currentStage,e.Message,null,null,e);
    }
   }
  }
  public void Sleep(int milliseconds){Thread.Sleep(milliseconds);}
 }

 public Task<string> Request(string action,object payload){
  return Task.Run(()=>{
   byte[] bytes=Encoding.UTF8.GetBytes(Json.Codec.Serialize(Json.Map("action",action,"payload",payload)));
   var clock=Stopwatch.StartNew();
   var transport=new Win32Transport(this,action=="preflight"?90000:300000);
   try{
    byte[] reply=PortablePipePolicy.Execute(
     transport,
     bytes,
     ()=>clock.Elapsed.TotalSeconds,
     PortablePipePolicy.DefaultWaitBudgetSeconds,
     Win32Message,
     s=>{stage=s;},
     ()=>{lock(gate){everConnected=true;connectFailed=false;}});
    return new UTF8Encoding(false,true).GetString(reply);
   }catch{
    lock(gate){if(!everConnected)connectFailed=true;}
    throw;
   }
  });
 }

 public void DisposeBroken(){
  bool shouldClose;
  lock(gate){
   if(disposed)return;
   bool exited;
   try { exited=Process.HasExited; } catch { exited=true; }
   shouldClose=exited||!everConnected;
   if(shouldClose)disposed=true;
  }
  if(!shouldClose)return;
  try{if(!Elevated&&!Process.HasExited)Process.Kill();}catch{}
  try{Process.Dispose();}catch{}
  try{stderrDone.Dispose();}catch{}
 }

 public void Dispose(){
  bool waitShutdown,exited;
  lock(gate){
   if(disposed)return;
   try { exited=Process.HasExited; } catch { exited=true; }
   waitShutdown=PortablePipePolicy.ShouldWaitShutdownOnDispose(exited,everConnected,connectFailed);
  }
  try{
   if(waitShutdown){
    var response=Request("shutdown",Json.Map());
    try{response.Wait(TimeSpan.FromSeconds(90));}catch{}
    if(!Process.WaitForExit(90000))throw new InvalidOperationException("便攜停止尚未完成；保留視窗重試，不強殺網路恢復工作");
   }else if(!exited&&!Elevated){
    // Never connected (no routes/Forward/WG started); clean up non-elevated startup-only child.
    try{Process.Kill();Process.WaitForExit(3000);}catch{}
   }
   lock(gate)disposed=true;
   Process.Dispose();
   stderrDone.Dispose();
  }catch{
   lock(gate)disposed=false;
   throw;
  }
 }
}
}
