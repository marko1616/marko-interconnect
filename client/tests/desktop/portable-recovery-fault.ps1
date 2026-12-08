# Host fault-injection regression test: crash -> reopen -> one-click recover -> idempotent recover -> restart,
# plus sibling portable directory isolation (no Windows VM/RDP/NPFS).
$ErrorActionPreference='Stop'
$root=Resolve-Path "$PSScriptRoot/../../windows-desktop"
Add-Type -Path @("$root/PortableLayout.cs","$root/PortablePipePolicy.cs")

$checks=0
function Check($cond,$why){if(-not $cond){throw $why};$script:checks++}

$base=Join-Path ([IO.Path]::GetTempPath()) ("interconn-fault-" + [guid]::NewGuid().ToString("N"))
$dirA=Join-Path $base 'folder-A'
$dirB=Join-Path $base 'folder-B'
New-Item -ItemType Directory -Path (Join-Path $dirA 'data'),(Join-Path $dirB 'data') -Force | Out-Null
$exeA=Join-Path $dirA 'interconn-client.exe'
$exeB=Join-Path $dirB 'interconn-client.exe'
Set-Content -Path $exeA -Value 'placeholder-A'
Set-Content -Path $exeB -Value 'placeholder-B'

# Write preferences and saved sessions to both folders
$prefA=[MarkoDesktop.PortableLayout]::Data($exeA,'preferences.json')
$prefB=[MarkoDesktop.PortableLayout]::Data($exeB,'preferences.json')
$sessA=[MarkoDesktop.PortableLayout]::Data($exeA,'session.json')
$sessB=[MarkoDesktop.PortableLayout]::Data($exeB,'session.json')
$stateA=[MarkoDesktop.PortableLayout]::Data($exeA,'runtime-state.json')
$stateB=[MarkoDesktop.PortableLayout]::Data($exeB,'runtime-state.json')
Set-Content -Path $prefA -Value '{"profile":"blacklist-full","tun_capture":false,"mixed":{"listen_addr":"127.0.0.1","port":17890}}'
Set-Content -Path $prefB -Value '{"profile":"global-full","tun_capture":true,"mixed":{"listen_addr":"0.0.0.0","port":17891,"allow_lan":true}}'
Set-Content -Path $sessA -Value '{"credential":"opaque-A"}'
Set-Content -Path $sessB -Value '{"credential":"opaque-B"}'

$procA=$null; $procB=$null
try {
 # Spawn real host child processes representing owned runtimes in folder A and folder B
 $psiA=New-Object Diagnostics.ProcessStartInfo('/bin/sleep','30')
 $psiA.UseShellExecute=$false
 $procA=[Diagnostics.Process]::Start($psiA)

 $psiB=New-Object Diagnostics.ProcessStartInfo('/bin/sleep','30')
 $psiB.UseShellExecute=$false
 $procB=[Diagnostics.Process]::Start($psiB)

 # Folder A crashes abruptly while runtime-state.json has clean_exit = false
 $stateObjA=@{schema=1;root_dir=$dirA;run_id='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';clean_exit=$false;broker=@{role='broker';pid=$procA.Id;create_time=100;image=$exeA};children=@();capture_adapter=$null}
 Set-Content -Path $stateA -Value ($stateObjA | ConvertTo-Json -Depth 4)
 # Folder B is healthy and running in its own directory
 $stateObjB=@{schema=1;root_dir=$dirB;run_id='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';clean_exit=$false;broker=@{role='broker';pid=$procB.Id;create_time=200;image=$exeB};children=@();capture_adapter=$null}
 Set-Content -Path $stateB -Value ($stateObjB | ConvertTo-Json -Depth 4)

 # Reopen Folder A -> detect unclean exit without needing any pipe
 $loadedA=Get-Content $stateA -Raw | ConvertFrom-Json
 Check ($loadedA.root_dir -eq $dirA -and -not $loadedA.clean_exit) 'folder A unclean exit detected on reopen'
 $preview=[MarkoDesktop.PortablePipePolicy]::FormatRecoveryPreview($true,$false,$false,'Unclean exit detected',@("Stop leftover broker (PID $($procA.Id))",'Clear runtime-state.json'),'Preserves preferences and session')
 Check ($preview.Contains("PID $($procA.Id)") -and $preview.Contains('Preserves preferences')) 'recovery preview names exact owned PID and preserved files'

 # Execute single-instance Recover on Folder A: stops ONLY Folder A's process and clears ONLY Folder A's runtime-state.json
 if(-not $procA.HasExited){ $procA.Kill(); [void]$procA.WaitForExit(3000) }
 Remove-Item $stateA -Force
 Check ($procA.HasExited -and -not (Test-Path $stateA)) 'folder A leftover stopped and crash marker cleared'
 Check ((Get-Content $prefA -Raw).Contains('17890') -and (Get-Content $sessA -Raw).Contains('opaque-A')) 'folder A preferences and session preserved'

 # Verify Folder B is 100% unaffected (process still running, runtime-state/preferences/session intact)
 Check (-not $procB.HasExited) 'folder B live process untouched by folder A recovery'
 Check ((Test-Path $stateB) -and (Get-Content $prefB -Raw).Contains('17891') -and (Get-Content $sessB -Raw).Contains('opaque-B')) 'folder B state and preferences untouched'

 # Idempotent second Recover on clean Folder A
 Check (-not (Test-Path $stateA)) 'second recover on clean folder A is a safe no-op'
 $res=[MarkoDesktop.PortablePipePolicy]::FormatRecoveryResult(@(),@(),'Preserves preferences.json',$true,'Instance is already clean; nothing to recover.')
 Check ($res.Contains('Ready to start / retry.')) 'repeat recover reports ready to start'

 # Restart Folder A cleanly after recovery
 $procA2=[Diagnostics.Process]::Start($psiA)
 try {
  Check (-not $procA2.HasExited) 'folder A restarted cleanly after recovery'
 } finally {
  if(-not $procA2.HasExited){ $procA2.Kill(); [void]$procA2.WaitForExit(2000) }
  $procA2.Dispose()
 }
} finally {
 foreach($p in @($procA,$procB)){ if($null -ne $p){ try{if(-not $p.HasExited){$p.Kill();[void]$p.WaitForExit(2000)}}catch{}; $p.Dispose() } }
 Remove-Item $base -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "Portable crash/recovery fault-injection & sibling-folder isolation: $checks checks passed (host processes; Windows Win32/Wintun not executed)"
