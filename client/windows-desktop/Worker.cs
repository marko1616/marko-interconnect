using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
namespace MarkoDesktop {
sealed class Worker:IDisposable {
 public readonly string Action,Kind;public readonly object Payload;public readonly Process Process;
 public readonly Stopwatch Clock=Stopwatch.StartNew();public readonly Task<string> Output;
 public readonly bool ReadOnly,IsPipeSession;public string Stage="Starting background worker";public string Errors="";public double? ExitedAt;
 readonly object gate=new object();Job job;readonly PortableSession pipeOwner;public object Storage;
 public Worker(PortableSession owner,string action,object payload,string kind){Action=action;Kind=kind;Payload=payload;Process=owner.Process;ReadOnly=action=="preflight";IsPipeSession=true;pipeOwner=owner;Stage="Portable control pipe";Output=owner.Request(action,payload);}
 public Worker(string exe,string action,object payload,string kind,bool serviceMode=false){
  Action=action;Kind=kind;Payload=payload;ReadOnly=action=="preflight";
  Process=new Process{StartInfo=new ProcessStartInfo(exe,(serviceMode?"--service-ui-task ":"--ui-task ")+action){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=new UTF8Encoding(false),StandardErrorEncoding=new UTF8Encoding(false)}};
  try{
   Process.Start();if(ReadOnly)job=new Job(Process);
   Process.ErrorDataReceived+=(s,e)=>{if(e.Data==null)return;lock(gate){if(e.Data.StartsWith("MARKO_STAGE:"))Stage=e.Data.Substring(12);else if(Errors.Length<4096)Errors+=(e.Data+"\n");}};
   Process.BeginErrorReadLine();Output=ReadBounded(Process.StandardOutput);
   // Exactly one writer owns stdin and EOF; ASCII JSON escapes survive Framework codepages.
   string text=Json.Wire(payload);
   if(Encoding.UTF8.GetByteCount(text)>65536)throw new InvalidOperationException("Request payload exceeds size limit");
   Process.StandardInput.Write(text);Process.StandardInput.Close();
  }catch{if(job!=null)job.Dispose();try{if(!Process.HasExited)Process.Kill();}catch{}Process.Dispose();throw;}
 }
 static async Task<string> ReadBounded(StreamReader reader){var b=new StringBuilder();var c=new char[4096];int n;while((n=await reader.ReadAsync(c,0,c.Length))!=0){if(b.Length+n>1048576)throw new InvalidDataException("worker stdout exceeded size limit (content not logged)");b.Append(c,0,n);}return b.ToString();}
 public string WaitState(){if(IsPipeSession){if(Output.IsCompleted)return "ready";return Clock.Elapsed.TotalSeconds>=(ReadOnly?90:300)?"timeout":"running";}double age=Clock.Elapsed.TotalSeconds;bool exited=Process.HasExited;if(exited&&!ExitedAt.HasValue)ExitedAt=age;return WorkerPolicy.State(age,ReadOnly?90:300,exited,Output.IsCompleted,ExitedAt.HasValue?age-ExitedAt.Value:0);}
 public string CurrentStage(){if(IsPipeSession&&pipeOwner!=null){string s=pipeOwner.CurrentStage;lock(gate)return String.IsNullOrEmpty(s)?Stage:(Stage=="Portable control pipe"?s:(Stage+" - "+s));}lock(gate)return Stage;}
 public void Dispose(){if(job!=null){job.Dispose();job=null;}if(!IsPipeSession)Process.Dispose();}
}
sealed class Job:IDisposable {
 [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateJobObject(IntPtr a,string n);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetInformationJobObject(IntPtr j,int c,ref Limits l,uint size);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool AssignProcessToJobObject(IntPtr j,IntPtr p);
 [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr h);
 [StructLayout(LayoutKind.Sequential)]struct Basic{public long p,j;public uint flags;public UIntPtr min,max;public uint active;public UIntPtr affinity;public uint priority,scheduling;}
 [StructLayout(LayoutKind.Sequential)]struct Limits{public Basic basic;public ulong r1,r2,r3,r4,r5,r6;public UIntPtr pm,jm,pp,pj;}
 IntPtr handle;
 public Job(Process p){handle=CreateJobObject(IntPtr.Zero,null);var l=new Limits();l.basic.flags=0x2000;if(handle==IntPtr.Zero||!SetInformationJobObject(handle,9,ref l,(uint)Marshal.SizeOf(l))||!AssignProcessToJobObject(handle,p.Handle)){int e=Marshal.GetLastWin32Error();Dispose();throw new System.ComponentModel.Win32Exception(e,"Unable to create read-only Job cleanup boundary; preflight was not started");}}
 public void Dispose(){if(handle!=IntPtr.Zero){CloseHandle(handle);handle=IntPtr.Zero;}}
}
}
