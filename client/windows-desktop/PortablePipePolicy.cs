using System;
using System.IO;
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
  if(!String.IsNullOrEmpty(stage))b.Append("階段：").Append(stage).Append("；");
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
   case 21:reason="桌面元件完整性校驗或鎖定失敗";break;
   case 22:reason="便攜元件雜湊校驗失敗或缺少必要檔案";break;
   case 23:reason="控制程序 Windows 使用者身分不一致（未啟動網路工作或保存憑證）";break;
   case 24:reason="控制程序無法監看 GUI 父程序生命週期";break;
   case 25:reason="此資料夾鎖定失敗或正由另一個便攜視窗使用";break;
   case 26:reason="便攜控制管道建立或 ACL 套用失敗";break;
   case 27:reason="便攜控制管道輪詢失敗";break;
   default:reason="便攜控制程序異常結束";break;
  }
  string clean=SanitizeStderr(stderr);
  return String.IsNullOrEmpty(clean)?reason:reason+"；詳情："+clean;
 }

 public static PortablePipeException OpenFailure(PipeOpenDecision decision,int win32Error,string nativeMessage,bool elevated){
  string sys=String.IsNullOrEmpty(nativeMessage)?"":("（"+nativeMessage.Trim()+"）");
  switch(decision){
   case PipeOpenDecision.FailAccessDenied:
    return new PortablePipeException(
     "開啟便攜控制管道",
     "拒絕存取便攜控制管道"+sys+"；未降低 ACL 或對端身分驗證"+(elevated?"（已提升模式）":""),
     win32Error);
   case PipeOpenDecision.FailTimeoutNotReady:
    return new PortablePipeException(
     "等待便攜控制管道就緒",
     "等待控制管道就緒逾時，控制程序仍在執行但尚未建管"+sys,
     win32Error);
   case PipeOpenDecision.FailTimeoutBusy:
    return new PortablePipeException(
     "等待便攜控制管道釋放",
     "控制管道持續忙碌逾時，上一筆請求尚未釋放管道"+sys,
     win32Error);
   default:
    return new PortablePipeException(
     "開啟便攜控制管道",
     "無法開啟便攜控制管道"+sys,
     win32Error);
  }
 }

 public static PortablePipeException PeerVerificationFailure(int? win32Error,string nativeMessage,uint actualPid,int expectedPid){
  if(win32Error.HasValue){
   string sys=String.IsNullOrEmpty(nativeMessage)?"":("（"+nativeMessage.Trim()+"）");
   return new PortablePipeException(
    "驗證控制程序身分 (PID)",
    "無法讀取控制管道伺服器 PID"+sys+"；未傳送憑證",
    win32Error.Value);
  }
  return new PortablePipeException(
   "驗證控制程序身分 (PID)",
   "管道對端程序（PID "+actualPid+"）不是本視窗啟動的控制程序（PID "+expectedPid+"）；未傳送憑證");
 }

 public static bool CanReuseSession(bool disposed,bool brokerExited,bool everConnected,bool connectFailed){
  if(disposed||brokerExited)return false;
  if(!everConnected&&connectFailed)return false;
  return true;
 }

 public static bool ShouldWaitShutdownOnDispose(bool brokerExited,bool everConnected,bool connectFailed){
  if(brokerExited)return false;
  if(!everConnected&&connectFailed)return false;
  return everConnected;
 }

 public static string FormatTransportError(bool isPipeSession,string stage,string message){
  if(isPipeSession){
   if(!String.IsNullOrEmpty(message)&&message.StartsWith("階段："))return "便攜控制管道失敗（"+message+"）";
   if(!String.IsNullOrEmpty(stage))return "便攜控制管道失敗（階段："+stage+"）："+message;
   return "便攜控制管道失敗："+message;
  }
  if(!String.IsNullOrEmpty(stage))return "worker stdout（階段："+stage+"）："+message;
  return "worker stdout："+message;
 }

 public static string FormatInvalidJsonError(bool isPipeSession){
  return isPipeSession
   ?"便攜控制管道回覆不是有效 JSON（未記錄內容）"
   :"worker → GUI stdout 不是有效 JSON（未記錄內容）";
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
   throw new PortablePipeException("編碼便攜控制請求","便攜控制請求大小無效（上限 4096 位元組，未記錄內容）");
  object handle=null;
  onStage("等待便攜控制管道就緒");
  while(true){
   if(transport.BrokerHasExited){
    throw new PortablePipeException(
     "啟動便攜控制程序",
     DescribeBrokerExit(transport.BrokerExitCode,transport.ReadBrokerStderr()),
     null,
     transport.BrokerExitCode);
   }
   int err=transport.TryOpen(out handle);
   if(err==0&&handle!=null)break;
   if(transport.BrokerHasExited){
    throw new PortablePipeException(
     "啟動便攜控制程序",
     DescribeBrokerExit(transport.BrokerExitCode,transport.ReadBrokerStderr()),
     null,
     transport.BrokerExitCode);
   }
   PipeOpenDecision decision=EvaluateOpenAttempt(err,elapsedSeconds(),waitBudgetSeconds);
   if(decision==PipeOpenDecision.RetryNotReady){
    onStage("等待便攜控制管道就緒");
    transport.Sleep(RetryPollMilliseconds);
    continue;
   }
   if(decision==PipeOpenDecision.RetryBusy){
    onStage("等待便攜控制管道釋放");
    transport.Sleep(RetryPollMilliseconds);
    continue;
   }
   throw OpenFailure(decision,err,formatWin32Message(err),transport.Elevated);
  }
  try{
   onStage("驗證控制程序身分 (PID)");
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
