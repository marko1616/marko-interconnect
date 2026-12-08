# Build/test host only. Compiles and exercises production PortablePipePolicy.cs with a fake transport.
$ErrorActionPreference='Stop'
$root=Resolve-Path "$PSScriptRoot/../../windows-desktop"
$fake=@"
using System;
using System.Collections.Generic;
using System.Text;
using MarkoDesktop;

public sealed class FakePortableTransport : IPortablePipeTransport {
 public bool Exited;
 public bool ExitAfterFirstOpen;
 public int ExitCodeValue;
 public int Pid = 4242;
 public bool IsElevated;
 public string StderrText = "";
 public Queue<int> OpenErrors = new Queue<int>();
 public int GetServerPidError;
 public uint ServerPidValue = 4242;
 public int OpenAttempts;
 public int SleepCount;
 public int CloseCount;
 public int ExchangeCalls;
 public List<string> Stages = new List<string>();
 public byte[] ReplyBytes = Encoding.UTF8.GetBytes("{\"ok\":true,\"value\":\"ok\"}");
 public Exception ExchangeFailure;
 public double ClockSeconds;
 public double ClockStepSeconds = 0.04;

 public bool BrokerHasExited { get { return Exited; } }
 public int BrokerExitCode { get { return ExitCodeValue; } }
 public int BrokerPid { get { return Pid; } }
 public bool Elevated { get { return IsElevated; } }
 public string ReadBrokerStderr() { return StderrText; }
 public int TryOpen(out object handle) {
  OpenAttempts++;
  int err = OpenErrors.Count > 0 ? OpenErrors.Dequeue() : 0;
  if (ExitAfterFirstOpen && OpenAttempts == 1) Exited = true;
  if (err == 0) { handle = new object(); return 0; }
  handle = null;
  return err;
 }
 public void CloseHandle(object handle) { if (handle != null) CloseCount++; }
 public int TryGetServerPid(object handle, out uint serverPid) {
  if (GetServerPidError != 0) { serverPid = 0; return GetServerPidError; }
  serverPid = ServerPidValue;
  return 0;
 }
 public byte[] Exchange(object handle, byte[] request, Action<string> onStage) {
  ExchangeCalls++;
  onStage("Sending portable control request");
  if (ExchangeFailure != null) throw ExchangeFailure;
  onStage("Reading portable control reply body");
  return ReplyBytes;
 }
 public void Sleep(int milliseconds) {
  SleepCount++;
  ClockSeconds += ClockStepSeconds;
 }
}
"@
$tmp=Join-Path ([IO.Path]::GetTempPath()) ("marko-fake-pipe-" + [guid]::NewGuid().ToString("N") + ".cs")
[IO.File]::WriteAllText($tmp,$fake,[Text.Encoding]::UTF8)
try { Add-Type -Path @("$root/PortablePipePolicy.cs",$tmp) } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }

$checks=0
function Check($cond,$why){if(-not $cond){throw $why};$script:checks++}
function Win32Text([int]$code){
 switch($code){
  2 { return "The system cannot find the file specified." }
  5 { return "Access is denied." }
  231 { return "All pipe instances are busy." }
  default { return "Win32 error $code" }
 }
}

# 1. Exact access mask & forbidden bits
$mask=[MarkoDesktop.PortablePipePolicy]::OperatorPipeAccess
Check ($mask -eq 0x00100083) "OperatorPipeAccess must be 0x00100083 (got 0x$($mask.ToString('x')))"
foreach($forbidden in @(0x4, 0x100, 0x10000, 0x20000, 0x40000, 0x80000)){
 Check (($mask -band $forbidden) -eq 0) "Forbidden access bit 0x$($forbidden.ToString('x')) set"
}

# 2. Startup -> transient not-ready (2) & busy (231) -> ready -> request -> shutdown
$t=[FakePortableTransport]::new()
$t.OpenErrors.Enqueue(2); $t.OpenErrors.Enqueue(231); $t.OpenErrors.Enqueue(0)
$verified=$false
$req=[Text.Encoding]::UTF8.GetBytes('{"action":"control","payload":{"op":"status"}}')
$reply=[MarkoDesktop.PortablePipePolicy]::Execute(
 $t, $req, { $t.ClockSeconds }, 30.0, { param($c) Win32Text $c }, { param($s) $t.Stages.Add($s) }, { $script:verified=$true }
)
Check ($verified) 'peer must be verified'
Check ([Text.Encoding]::UTF8.GetString($reply) -eq '{"ok":true,"value":"ok"}') 'reply roundtrip'
Check ($t.OpenAttempts -eq 3 -and $t.SleepCount -eq 2 -and $t.CloseCount -eq 1 -and $t.ExchangeCalls -eq 1) 'transient retries then single exchange'
Check ($t.Stages -contains 'Waiting for portable control pipe' -and $t.Stages -contains 'Waiting for busy control pipe' -and $t.Stages -contains 'Verifying broker peer identity (PID)') 'stages recorded'
# Shutdown over same verified session
$t.OpenErrors.Enqueue(0)
$t.ReplyBytes=[Text.Encoding]::UTF8.GetBytes('{"ok":true,"value":"stopped"}')
$shut=[MarkoDesktop.PortablePipePolicy]::Execute(
 $t, [Text.Encoding]::UTF8.GetBytes('{"action":"shutdown","payload":{}}'), { 0.0 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {}
)
Check ([Text.Encoding]::UTF8.GetString($shut) -eq '{"ok":true,"value":"stopped"}') 'shutdown request succeeds'
Check ([MarkoDesktop.PortablePipePolicy]::CanReuseSession($false,$false,$true,$false,$false)) 'healthy session reusable'
Check ([MarkoDesktop.PortablePipePolicy]::ShouldWaitShutdownOnDispose($false,$true,$false,$false)) 'active session waits graceful shutdown'

# 3. Immediate ERROR_ACCESS_DENIED (5): no sleep, preserves Win32 5 & stage, never says worker stdout
$t=[FakePortableTransport]::new(); $t.OpenErrors.Enqueue(5)
$err=$null
try {
 [void][MarkoDesktop.PortablePipePolicy]::Execute($t, $req, { 0.01 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
} catch [MarkoDesktop.PortablePipeException] { $err=$_.Exception }
Check ($null -ne $err) 'access denied must throw PortablePipeException'
Check ($err.Win32Error -eq 5 -and $t.OpenAttempts -eq 1 -and $t.SleepCount -eq 0 -and $t.ExchangeCalls -eq 0) 'access denied fails immediately with code 5 and zero writes'
$uiMsg=[MarkoDesktop.PortablePipePolicy]::FormatTransportError($true, $err.Stage, $err.Message)
Check ($uiMsg.Contains('[Win32 5]') -and $uiMsg.Contains('Opening portable control pipe') -and $uiMsg.Contains('Access is denied')) 'native Win32 error and stage preserved'
Check (-not $uiMsg.Contains('stdout')) "pipe error must never be mislabeled as stdout: $uiMsg"

# 4. Broker exits early (codes 21..27) and post-open race: fails immediately with exit code + stderr, then retry with new session succeeds
foreach($code in 21..27){
 $t=[FakePortableTransport]::new(); $t.Exited=$true; $t.ExitCodeValue=$code; $t.StderrText="stage-$code os error 5`nsecret-free"
 $err=$null
 try {
  [void][MarkoDesktop.PortablePipePolicy]::Execute($t, $req, { 0.0 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
 } catch [MarkoDesktop.PortablePipeException] { $err=$_.Exception }
 Check ($null -ne $err -and $err.BrokerExitCode -eq $code -and $t.OpenAttempts -eq 0) "broker exit $code must fail before TryOpen"
 Check ($err.Message.Contains("[ExitCode $code]") -and $err.Message.Contains("stage-$code os error 5")) "broker exit $code preserves detail"
 Check (-not [MarkoDesktop.PortablePipePolicy]::CanReuseSession($false,$true,$false,$true,$false)) 'exited session not reusable'
 Check (-not [MarkoDesktop.PortablePipePolicy]::ShouldWaitShutdownOnDispose($true,$false,$true,$false)) 'exited session does not wait shutdown'
}
# Post-open race: TryOpen returns 2 while broker exits concurrently -> must report ExitCode 26, not error 2
$t=[FakePortableTransport]::new(); $t.OpenErrors.Enqueue(2); $t.ExitAfterFirstOpen=$true; $t.ExitCodeValue=26; $t.StderrText='create_named_pipe (Win32 error 5)'
$err=$null
try {
 [void][MarkoDesktop.PortablePipePolicy]::Execute($t, $req, { 0.01 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
} catch [MarkoDesktop.PortablePipeException] { $err=$_.Exception }
Check ($null -ne $err -and $err.BrokerExitCode -eq 26 -and $t.SleepCount -eq 0) 'post-open broker exit detected immediately'

# Broken/EOF session after previous connection must NOT be reused or block dispose
Check (-not [MarkoDesktop.PortablePipePolicy]::CanReuseSession($false,$false,$true,$false,$true)) 'broken EOF session discarded on retry'
Check (-not [MarkoDesktop.PortablePipePolicy]::ShouldWaitShutdownOnDispose($false,$true,$false,$true)) 'broken EOF session does not hang dispose'

# Retry with fresh session succeeds after failed session is discarded
$fresh=[FakePortableTransport]::new(); $fresh.OpenErrors.Enqueue(0)
$retryReply=[MarkoDesktop.PortablePipePolicy]::Execute($fresh, $req, { 0.0 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
Check ([Text.Encoding]::UTF8.GetString($retryReply) -eq '{"ok":true,"value":"ok"}') 'retry on fresh session succeeds'

# 5. Distinguish timeout not-ready (2) vs timeout busy (231)
foreach($case in @(@(2,'Waiting for portable control pipe'),@(231,'Waiting for busy control pipe'))){
 $t=[FakePortableTransport]::new(); $t.OpenErrors.Enqueue($case[0]); $t.ClockSeconds=31.0
 $err=$null
 try {
  [void][MarkoDesktop.PortablePipePolicy]::Execute($t, $req, { $t.ClockSeconds }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
 } catch [MarkoDesktop.PortablePipeException] { $err=$_.Exception }
 Check ($null -ne $err -and $err.Win32Error -eq $case[0] -and $err.Stage -eq $case[1]) "timeout distinction for $($case[0])"
}

# 6. Peer PID verification failure (Win32 error vs mismatch): zero writes, no token leakage
$secretToken='SUPER_SECRET_DEVICE_TOKEN_XYZ987'
$secretReq=[Text.Encoding]::UTF8.GetBytes("{`"action`":`"install`",`"payload`":{`"token`":`"$secretToken`"}}")
$t=[FakePortableTransport]::new(); $t.OpenErrors.Enqueue(0); $t.ServerPidValue=9999
$err=$null
try {
 [void][MarkoDesktop.PortablePipePolicy]::Execute($t, $secretReq, { 0.0 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
} catch [MarkoDesktop.PortablePipeException] { $err=$_.Exception }
Check ($null -ne $err -and $t.ExchangeCalls -eq 0 -and $t.CloseCount -eq 1) 'PID mismatch blocks write and closes handle'
Check (-not $err.Message.Contains($secretToken)) 'PID mismatch must never leak token'

$t=[FakePortableTransport]::new(); $t.OpenErrors.Enqueue(0); $t.GetServerPidError=5
$err=$null
try {
 [void][MarkoDesktop.PortablePipePolicy]::Execute($t, $secretReq, { 0.0 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
} catch [MarkoDesktop.PortablePipeException] { $err=$_.Exception }
Check ($null -ne $err -and $err.Win32Error -eq 5 -and $t.ExchangeCalls -eq 0 -and $t.CloseCount -eq 1) 'PID query Win32 error preserved and blocks write'
Check (-not $err.Message.Contains($secretToken)) 'PID query error must never leak token'

# 7. Oversized request rejected without leaking token
$huge=[Text.Encoding]::UTF8.GetBytes($secretToken + ('a' * 4100))
$err=$null
try {
 [void][MarkoDesktop.PortablePipePolicy]::Execute([FakePortableTransport]::new(), $huge, { 0.0 }, 30.0, { param($c) Win32Text $c }, { param($s) }, {})
} catch [MarkoDesktop.PortablePipeException] { $err=$_.Exception }
Check ($null -ne $err -and -not $err.Message.Contains($secretToken)) 'oversized request error never leaks token'

# 8. Invalid JSON & transport label distinction (pipe vs stdout)
$pipeJson=[MarkoDesktop.PortablePipePolicy]::FormatInvalidJsonError($true)
$stdoutJson=[MarkoDesktop.PortablePipePolicy]::FormatInvalidJsonError($false)
Check ((-not $pipeJson.Contains('stdout')) -and $stdoutJson.Contains('stdout')) 'invalid JSON message distinguishes pipe vs stdout'
$stdoutErr=[MarkoDesktop.PortablePipePolicy]::FormatTransportError($false,'Preflight','EOF')
Check ($stdoutErr.Contains('worker stdout') -and $stdoutErr.Contains('Preflight')) 'stdout worker retains stdout label and stage'

# 9. Mixed HTTP/SOCKS5 input validation & LAN opt-in & password redaction
$na=''; $np=0; $nu=''
Check ([MarkoDesktop.PortablePipePolicy]::ValidateMixedListenerInputs('0.0.0.0','10808',$false,$true,'alice','GoodPass123',[ref]$na,[ref]$np,[ref]$nu) -ne '') 'non-loopback without allowLan rejected'
Check ([MarkoDesktop.PortablePipePolicy]::ValidateMixedListenerInputs('0.0.0.0','10808',$true,$false,'alice','GoodPass123',[ref]$na,[ref]$np,[ref]$nu) -ne '') 'LAN without auth rejected'
$badPw='short'
$pwErr=[MarkoDesktop.PortablePipePolicy]::ValidateMixedListenerInputs('127.0.0.1','10808',$false,$true,'alice',$badPw,[ref]$na,[ref]$np,[ref]$nu)
Check ($pwErr -ne '' -and -not $pwErr.Contains($badPw)) 'bad password rejected without echoing password'
$okErr=[MarkoDesktop.PortablePipePolicy]::ValidateMixedListenerInputs('0.0.0.0','10808',$true,$true,'alice','StrongPass99',[ref]$na,[ref]$np,[ref]$nu)
Check ($okErr -eq '' -and $na -eq '0.0.0.0' -and $np -eq 10808 -and $nu -eq 'alice') 'valid LAN mixed config accepted'
$defErr=[MarkoDesktop.PortablePipePolicy]::ValidateMixedListenerInputs('','0',$false,$true,'','',[ref]$na,[ref]$np,[ref]$nu)
Check ($defErr -eq '' -and $na -eq '127.0.0.1' -and $np -eq 0 -and $nu -eq 'interconn') 'default loopback and interconn username'

# 10. Status summary: TUN Off explicitly states apps must configure a proxy; TUN On shows Mixed also active
$sOff=[MarkoDesktop.PortablePipePolicy]::FormatStatusSummary($true,'127.0.0.1',17890,$false,$true,$false,$false,$false,'Stopped','dev-1')
Check ($sOff.Contains('Mixed HTTP/SOCKS5: Running (127.0.0.1:17890, Auth: On, LAN: Off)') -and $sOff.Contains('apps must configure a proxy')) 'TUN off shows mixed running and proxy notice'
$sOn=[MarkoDesktop.PortablePipePolicy]::FormatStatusSummary($true,'0.0.0.0',10808,$true,$true,$true,$true,$true,'Running','dev-1')
Check ($sOn.Contains('Mixed HTTP/SOCKS5: Running (0.0.0.0:10808, Auth: On, LAN: On)') -and $sOn.Contains('TUN Capture: Running (Mixed proxy also active)')) 'TUN on shows both mixed and TUN active'

# 11. Recovery preview & result formatting
$prev=[MarkoDesktop.PortablePipePolicy]::FormatRecoveryPreview($true,$false,$true,'Unclean exit',@('Stop leftover broker (PID 1001)'),'Preserves preferences.json')
Check ($prev.Contains('Stop leftover broker (PID 1001)') -and $prev.Contains('Preserves preferences.json') -and $prev.Contains('UAC')) 'recovery preview lists exact items and preservation'
$res=[MarkoDesktop.PortablePipePolicy]::FormatRecoveryResult(@('Stopped PID 1001','Cleared runtime-state.json'),@(),'Preserves preferences.json',$true,'Recovery succeeded.')
Check ($res.Contains('Stopped PID 1001') -and $res.Contains('Ready to start / retry.')) 'recovery result states cleaned items and readiness'

Write-Output "Portable pipe, mixed listener, and recovery policy: $checks checks passed (host fake transport; Windows NPFS/UAC/MIC not executed)"
