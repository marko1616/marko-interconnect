using System;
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
 public readonly Process Process;public readonly bool Elevated;readonly string name;bool disposed;
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern SafeFileHandle CreateFile(string n,uint a,uint s,IntPtr sa,uint d,uint f,IntPtr t);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool CancelIoEx(SafeFileHandle h,IntPtr operation);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(SafeFileHandle h,out uint pid);
 public PortableSession(string exe,bool elevated,bool probe=false){
  string nonce=Guid.NewGuid().ToString("N");name=@"\\.\pipe\MarkoPortable-"+nonce+"-control";Elevated=elevated;
  string data=Path.Combine(Path.GetDirectoryName(exe),"data");Directory.CreateDirectory(data);
  using(var f=new FileStream(Path.Combine(data,"runtime.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.ReadWrite)){}
  var info=new ProcessStartInfo(exe,(probe?"--portable-probe ":"--portable-broker ")+nonce+" "+WindowsIdentity.GetCurrent().User.Value+" "+System.Diagnostics.Process.GetCurrentProcess().Id){UseShellExecute=elevated,CreateNoWindow=!elevated};if(elevated)info.Verb="runas";
  Process=Process.Start(info);if(Process==null)throw new InvalidOperationException("未啟動便攜控制程序");
 }
 static byte[] Exact(Stream f,int n){var b=new byte[n];int p=0,k;while(p<n&&(k=f.Read(b,p,n-p))>0)p+=k;if(p!=n)throw new EndOfStreamException("便攜控制已結束，沒有完整回覆");return b;}
 public Task<string> Request(string action,object payload){return Task.Run(()=>{
  byte[] bytes=Encoding.UTF8.GetBytes(Json.Codec.Serialize(Json.Map("action",action,"payload",payload)));if(bytes.Length>4096)throw new InvalidOperationException("便攜控制請求過長");
  var end=DateTime.UtcNow.AddSeconds(15);SafeFileHandle handle;
  while(true){if(Process.HasExited)throw new InvalidOperationException("便攜控制程序退出："+Process.ExitCode+"；可能是元件校驗或此目錄已被另一視窗使用");
   handle=CreateFile(name,0x00100003,0,IntPtr.Zero,3,0x40110000,IntPtr.Zero);if(!handle.IsInvalid)break;int err=Marshal.GetLastWin32Error();handle.Dispose();if((err!=2&&err!=231)||DateTime.UtcNow>=end)throw new System.ComponentModel.Win32Exception(err,"便攜控制管道不可用");Thread.Sleep(40);
  }
  using(handle)using(var deadline=new Timer(_=>{try{CancelIoEx(handle,IntPtr.Zero);handle.Dispose();}catch{}},null,action=="preflight"?90000:300000,Timeout.Infinite)){uint pid;if(!GetNamedPipeServerProcessId(handle,out pid)||pid!=(uint)Process.Id)throw new InvalidOperationException("管道不是本視窗啟動的控制程序；未傳送憑證");
   using(var f=new FileStream(handle,FileAccess.ReadWrite,4096,true)){f.Write(bytes,0,bytes.Length);f.Flush();int n=BitConverter.ToInt32(Exact(f,4),0);if(n<=0||n>65536)throw new InvalidDataException("便攜控制回覆大小無效");return new UTF8Encoding(false,true).GetString(Exact(f,n));}
  }
 });}
 public void Dispose(){if(disposed)return;try{if(!Process.HasExited){var response=Request("shutdown",Json.Map());try{response.Wait(TimeSpan.FromSeconds(90));}catch{}if(!Process.WaitForExit(90000))throw new InvalidOperationException("便攜停止尚未完成；保留視窗重試，不強殺網路恢復工作");}disposed=true;Process.Dispose();}catch{disposed=false;throw;}}
}
}
