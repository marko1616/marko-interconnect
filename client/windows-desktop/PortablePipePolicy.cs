using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;

namespace MarkoDesktop {
public enum PipeOpenDecision {
 RetryNotReady,
 RetryBusy,
 FailAccessDenied,
 FailTimeoutNotReady,
 FailTimeoutBusy,
 FailWin32
}

public sealed class PortablePipeException:IOException {
 public readonly string Stage;
 public readonly int? Win32Error;
 public readonly int? BrokerExitCode;
 public PortablePipeException(string stage,string message,int? win32Error=null,int? brokerExitCode=null,Exception inner=null)
  :base(FormatFull(stage,message,win32Error,brokerExitCode),inner){
  Stage=stage??"";
  Win32Error=win32Error;
  BrokerExitCode=brokerExitCode;
 }
 static string FormatFull(string stage,string message,int? win32Error,int? brokerExitCode){
  var b=new StringBuilder();
  if(!String.IsNullOrEmpty(stage))b.Append("Stage: ").Append(stage).Append("; ");
  b.Append(message);
  if(win32Error.HasValue)b.Append(" [Win32 ").Append(win32Error.Value).Append("]");
  if(brokerExitCode.HasValue)b.Append(" [ExitCode ").Append(brokerExitCode.Value).Append("]");
  return b.ToString();
 }
}

public interface IPortablePipeTransport {
 bool BrokerHasExited { get; }
 int BrokerExitCode { get; }
 int BrokerPid { get; }
 bool Elevated { get; }
 string ReadBrokerStderr();
 int TryOpen(out object handle);
 void CloseHandle(object handle);
 int TryGetServerPid(object handle,out uint serverPid);
 byte[] Exchange(object handle,byte[] request,Action<string> onStage);
 void Sleep(int milliseconds);
}

public static class PortablePipePolicy {
 // FILE_READ_DATA (0x1) | FILE_WRITE_DATA (0x2) | FILE_READ_ATTRIBUTES (0x80) | SYNCHRONIZE (0x100000).
 // Matches operator_pipe_sddl in marko-windows-selector-pipe; omits FILE_CREATE_PIPE_INSTANCE (0x4).
 public const uint OperatorPipeAccess=0x00100083;
 // FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION.
 public const uint PipeOpenFlags=0x40110000;
 public const double DefaultWaitBudgetSeconds=30.0;
 public const int RetryPollMilliseconds=40;

 public const int ErrorFileNotFound=2;
 public const int ErrorAccessDenied=5;
 public const int ErrorPipeBusy=231;

 public static PipeOpenDecision EvaluateOpenAttempt(int win32Error,double elapsedSeconds,double budgetSeconds){
  if(win32Error==ErrorAccessDenied)return PipeOpenDecision.FailAccessDenied;
  if(win32Error==ErrorFileNotFound)return elapsedSeconds<budgetSeconds?PipeOpenDecision.RetryNotReady:PipeOpenDecision.FailTimeoutNotReady;
  if(win32Error==ErrorPipeBusy)return elapsedSeconds<budgetSeconds?PipeOpenDecision.RetryBusy:PipeOpenDecision.FailTimeoutBusy;
  return PipeOpenDecision.FailWin32;
 }

 public static string SanitizeStderr(string raw){
  if(String.IsNullOrEmpty(raw))return "";
  var b=new StringBuilder(Math.Min(raw.Length,512));
  foreach(char c in raw){
   if(b.Length>=512)break;
   if(c=='\r'||c=='\n'||c=='\t')b.Append(' ');
   else if(!Char.IsControl(c))b.Append(c);
  }
  return b.ToString().Trim();
 }

 public static string DescribeBrokerExit(int exitCode,string stderr){
  string reason;
  switch(exitCode){
   case 21:reason="Desktop UI integrity check or file lock failed";break;
   case 22:reason="Portable component hash verification failed or required file is missing";break;
   case 23:reason="Elevated broker Windows user SID did not match (no runtime started or credential saved)";break;
   case 24:reason="Broker could not watch the GUI parent process lifecycle";break;
   case 25:reason="Portable folder lock failed or is held by another running window (click Recover if a previous window crashed)";break;
   case 26:reason="Portable control pipe creation or ACL setup failed";break;
   case 27:reason="Portable control pipe poll failed";break;
   default:reason="Portable broker process exited unexpectedly";break;
  }
  string clean=SanitizeStderr(stderr);
  return String.IsNullOrEmpty(clean)?reason:reason+"; detail: "+clean;
 }

 public static PortablePipeException OpenFailure(PipeOpenDecision decision,int win32Error,string nativeMessage,bool elevated){
  string sys=String.IsNullOrEmpty(nativeMessage)?"":(" ("+nativeMessage.Trim()+")");
  switch(decision){
   case PipeOpenDecision.FailAccessDenied:
    return new PortablePipeException(
     "Opening portable control pipe",
     "Access denied opening portable control pipe"+sys+"; ACL and peer verification were not weakened"+(elevated?" (elevated mode)":""),
     win32Error);
   case PipeOpenDecision.FailTimeoutNotReady:
    return new PortablePipeException(
     "Waiting for portable control pipe",
     "Timed out waiting for control pipe readiness while broker process is still running"+sys,
     win32Error);
   case PipeOpenDecision.FailTimeoutBusy:
    return new PortablePipeException(
     "Waiting for busy control pipe",
     "Timed out waiting for busy control pipe to release its previous request"+sys,
     win32Error);
   default:
    return new PortablePipeException(
     "Opening portable control pipe",
     "Unable to open portable control pipe"+sys,
     win32Error);
  }
 }

 public static PortablePipeException PeerVerificationFailure(int? win32Error,string nativeMessage,uint actualPid,int expectedPid){
  if(win32Error.HasValue){
   string sys=String.IsNullOrEmpty(nativeMessage)?"":(" ("+nativeMessage.Trim()+")");
   return new PortablePipeException(
    "Verifying broker peer identity (PID)",
    "Failed to query control pipe server PID"+sys+"; credentials were not transmitted",
    win32Error.Value);
  }
  return new PortablePipeException(
   "Verifying broker peer identity (PID)",
   "Control pipe peer PID ("+actualPid+") does not match the broker started by this window (PID "+expectedPid+"); credentials were not transmitted");
 }

 public static bool CanReuseSession(bool disposed,bool brokerExited,bool everConnected,bool connectFailed,bool broken){
  if(disposed||brokerExited||broken)return false;
  if(!everConnected&&connectFailed)return false;
  return true;
 }

 public static bool CanReuseSession(bool disposed,bool brokerExited,bool everConnected,bool connectFailed){
  return CanReuseSession(disposed,brokerExited,everConnected,connectFailed,false);
 }

 public static bool ShouldWaitShutdownOnDispose(bool brokerExited,bool everConnected,bool connectFailed,bool broken){
  if(brokerExited||broken)return false;
  if(!everConnected&&connectFailed)return false;
  return everConnected;
 }

 public static bool ShouldWaitShutdownOnDispose(bool brokerExited,bool everConnected,bool connectFailed){
  return ShouldWaitShutdownOnDispose(brokerExited,everConnected,connectFailed,false);
 }

 public static string FormatTransportError(bool isPipeSession,string stage,string message){
  if(isPipeSession){
   if(!String.IsNullOrEmpty(message)&&message.StartsWith("Stage: "))return "Portable control pipe failed ("+message+")";
   if(!String.IsNullOrEmpty(stage))return "Portable control pipe failed (Stage: "+stage+"): "+message;
   return "Portable control pipe failed: "+message;
  }
  if(!String.IsNullOrEmpty(stage))return "worker stdout (Stage: "+stage+"): "+message;
  return "worker stdout: "+message;
 }

 public static string FormatInvalidJsonError(bool isPipeSession){
  return isPipeSession
   ?"Portable control pipe reply is not valid JSON (content not logged)"
   :"worker -> GUI stdout is not valid JSON (content not logged)";
 }

 public static string ValidateMixedListenerInputs(string listenAddr,string portText,bool allowLan,bool authRequired,string username,string password,out string normalizedAddr,out int port,out string normalizedUser){
  normalizedAddr="";port=0;normalizedUser="";
  string addr=(listenAddr??"").Trim();
  if(addr.Length==0)addr=allowLan?"0.0.0.0":"127.0.0.1";
  IPAddress ip;
  if(!IPAddress.TryParse(addr,out ip)||ip.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork)
   return "Listen address must be a valid IPv4 address (e.g. 127.0.0.1 or 0.0.0.0).";
  if(!IPAddress.IsLoopback(ip)&&!allowLan)
   return "Non-loopback listen address requires enabling 'Allow LAN sharing' explicitly.";
  if(allowLan&&!authRequired)
   return "LAN sharing requires proxy authentication (username and password).";
  string ptxt=(portText??"").Trim();
  if(ptxt.Length==0){port=0;}
  else if(!Int32.TryParse(ptxt,out port)||port<0||port>65535)
   return "Listen port must be 0 (auto) or 1-65535.";
  string u=(username??"").Trim();
  if(u.Length==0)u="interconn";
  if(authRequired){
   if(u.Length>64)return "Proxy username must be 1-64 ASCII characters without ':'.";
   foreach(char c in u)if(c<33||c>126||c==':')return "Proxy username must be 1-64 printable ASCII characters without spaces or ':'.";
  }
  string pw=(password??"").Trim();
  if(pw.Length>0){
   if(pw.Length<8||pw.Length>128)return "Proxy password must be 8-128 printable ASCII characters (or leave blank to auto-generate/keep).";
   foreach(char c in pw)if(c<33||c>126)return "Proxy password must contain only printable ASCII characters without spaces.";
  }
  normalizedAddr=ip.ToString();
  normalizedUser=u;
  return "";
 }

 public static string FormatStatusSummary(bool mixedRunning,string listenAddr,int port,bool allowLan,bool authRequired,bool tunEnabled,bool tunRunning,bool wgConfigured,string wgState,string device){
  string addr=String.IsNullOrEmpty(listenAddr)?"127.0.0.1":listenAddr;
  string mixedPart=mixedRunning
   ?("Mixed HTTP/SOCKS5: Running ("+addr+":"+port+", Auth: "+(authRequired?"On":"Off")+", LAN: "+(allowLan?"On":"Off")+")")
   :("Mixed HTTP/SOCKS5: Stopped (configured "+addr+":"+(port>0?port.ToString():"auto")+")");
  string tunPart=tunEnabled
   ?(tunRunning?"TUN Capture: Running (Mixed proxy also active)":"TUN Capture: Enabled / Stopped")
   :"TUN Capture: Off (apps must configure a proxy)";
  string wgPart=wgConfigured?("WG: "+(String.IsNullOrEmpty(wgState)?"Stopped":wgState)):"WG: Not configured";
  return mixedPart+"  |  "+tunPart+"\r\n"+wgPart+"  |  Device: "+(String.IsNullOrEmpty(device)?"(not connected)":device);
 }

 public static string FormatRecoveryPreview(bool needed,bool foreignIgnored,bool requiresElevation,string summary,string[] itemLabels,string preserves){
  var lines=new List<string>();
  lines.Add(summary);
  if(needed&&itemLabels!=null&&itemLabels.Length>0){
   lines.Add("Planned actions (scoped to this portable folder only):");
   foreach(string item in itemLabels)lines.Add("  - "+item);
  }
  if(requiresElevation)lines.Add("Elevation: one-shot UAC approval will be requested to stop an owned elevated process or remove an owned capture adapter.");
  if(!String.IsNullOrEmpty(preserves))lines.Add("Preserved: "+preserves);
  if(foreignIgnored)lines.Add("Safety: foreign folder state was ignored; no other instance will be modified.");
  return String.Join("\r\n",lines);
 }

 public static string FormatRecoveryResult(string[] cleaned,string[] remaining,string preserves,bool readyToStart,string summary){
  var lines=new List<string>();
  lines.Add(summary);
  if(cleaned!=null&&cleaned.Length>0){
   lines.Add("Cleaned:");
   foreach(string c in cleaned)lines.Add("  - "+c);
  }
  if(remaining!=null&&remaining.Length>0){
   lines.Add("Still active (retry Recover):");
   foreach(string r in remaining)lines.Add("  - "+r);
  }
  if(!String.IsNullOrEmpty(preserves))lines.Add("Preserved: "+preserves);
  lines.Add("Restart status: "+(readyToStart?"Ready to start / retry.":"Not yet clean; retry Recover before starting."));
  return String.Join("\r\n",lines);
 }

 // Shared production open -> verify peer PID -> exchange state machine used by PortableSession
 // and exercised directly in host unit tests with fake transports.
 public static byte[] Execute(
  IPortablePipeTransport transport,
  byte[] request,
  Func<double> elapsedSeconds,
  double waitBudgetSeconds,
  Func<int,string> formatWin32Message,
  Action<string> onStage,
  Action onVerifiedPeer){
  if(request==null||request.Length==0||request.Length>4096)
   throw new PortablePipeException("Encoding portable control request","Portable control request size is invalid (limit 4096 bytes; content not logged)");
  object handle=null;
  onStage("Waiting for portable control pipe");
  while(true){
   if(transport.BrokerHasExited){
    throw new PortablePipeException(
     "Starting portable broker",
     DescribeBrokerExit(transport.BrokerExitCode,transport.ReadBrokerStderr()),
     null,
     transport.BrokerExitCode);
   }
   int err=transport.TryOpen(out handle);
   if(err==0&&handle!=null)break;
   if(transport.BrokerHasExited){
    throw new PortablePipeException(
     "Starting portable broker",
     DescribeBrokerExit(transport.BrokerExitCode,transport.ReadBrokerStderr()),
     null,
     transport.BrokerExitCode);
   }
   PipeOpenDecision decision=EvaluateOpenAttempt(err,elapsedSeconds(),waitBudgetSeconds);
   if(decision==PipeOpenDecision.RetryNotReady){
    onStage("Waiting for portable control pipe");
    transport.Sleep(RetryPollMilliseconds);
    continue;
   }
   if(decision==PipeOpenDecision.RetryBusy){
    onStage("Waiting for busy control pipe");
    transport.Sleep(RetryPollMilliseconds);
    continue;
   }
   throw OpenFailure(decision,err,formatWin32Message(err),transport.Elevated);
  }
  try{
   onStage("Verifying broker peer identity (PID)");
   uint serverPid;
   int pidErr=transport.TryGetServerPid(handle,out serverPid);
   if(pidErr!=0)throw PeerVerificationFailure(pidErr,formatWin32Message(pidErr),0,transport.BrokerPid);
   if(serverPid==0||serverPid!=(uint)transport.BrokerPid)
    throw PeerVerificationFailure(null,"",serverPid,transport.BrokerPid);
   if(onVerifiedPeer!=null)onVerifiedPeer();
   return transport.Exchange(handle,request,onStage);
  }finally{
   transport.CloseHandle(handle);
  }
 }
}
}
