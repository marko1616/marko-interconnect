# Fixed application-owned installer journal. No operation is exposed on the daily pipe.
$ErrorActionPreference='Stop'
[Console]::InputEncoding=New-Object Text.UTF8Encoding($false)
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$p=[Console]::In.ReadToEnd()|ConvertFrom-Json
$root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'MarkoDesktop'
$journal=Join-Path $root 'private\install-journal'
$names=@('MarkoV1Forward','MarkoV1WireGuard','MarkoManager')
$sc=Join-Path ([Environment]::GetFolderPath('System')) 'sc.exe'
$files=@('bin\marko-interconnect-dispatcher-client.exe','bin\marko-capture.exe','bin\Marko.Native.exe','bin\sing-box.exe','bin\libcronet.dll','bin\wintun.dll','private\config.json','public\payload.json')
function Svc($n){Get-CimInstance Win32_Service -Filter ("Name='"+$n+"'")}
function StopOwned($n){$s=Svc $n;if($s -and $s.State -ne 'Stopped'){Stop-Service -Name $n -ErrorAction Stop;(Get-Service $n).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(45))}}
switch($p.op){
 'snapshot'{
  if(Test-Path -LiteralPath $journal){throw 'Previous interrupted installation needs Restore before retry'}
  [IO.Directory]::CreateDirectory($journal)|Out-Null
  try {
  $states=@(foreach($n in $names){$s=Svc $n;if($s){
   if($s.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')){throw 'Cannot migrate a custom service account automatically'}
   $sd=(& $sc sdshow $n | Where-Object {$_ -match '^D:'}) -join ''
   if($LASTEXITCODE -ne 0 -or -not $sd){throw 'Cannot save existing service ACL'}
   @{name=$n;path=$s.PathName;display=$s.DisplayName;start=$s.StartMode;running=($s.State -eq 'Running');sddl=$sd}
  }})
  $present=@(foreach($rel in $files){$f=Join-Path $root $rel;if(Test-Path -LiteralPath $f){if((Get-Item -LiteralPath $f).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse file rejected'};$dst=Join-Path $journal $rel;[IO.Directory]::CreateDirectory((Split-Path $dst))|Out-Null;Copy-Item -LiteralPath $f -Destination $dst;$rel}})
  @{services=$states;files=$present}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $journal 'receipt.json') -Encoding UTF8
  'saved'
  } catch {Remove-Item -LiteralPath $journal -Recurse;throw}
 }
 'restore'{
  $receipt=Join-Path $journal 'receipt.json'
  if(-not (Test-Path -LiteralPath $receipt)){throw 'No complete installer recovery receipt; no service changed'}
  $r=Get-Content -LiteralPath $receipt -Raw|ConvertFrom-Json
  if(@($r.services|Where-Object {$_.name -notin $names}).Count -or @($r.files|Where-Object {$_ -notin $files}).Count){throw 'Invalid recovery receipt'}
  # Recheck exact registrations before stopping anything, not after cleanup.
  $modes=@{MarkoV1Forward='v1-desktop-forward-service';MarkoV1WireGuard='v1-desktop-wg-service';MarkoManager='v1-manager-service'}
  $image=Join-Path $root 'bin\marko-interconnect-dispatcher-client.exe'
  foreach($n in $names){$current=Svc $n;if($current){
   $old=@($r.services|Where-Object name -eq $n)
   $own=($current.PathName -ceq ('"'+$image+'" '+$modes[$n])) -or ($current.PathName -ceq ($image+' '+$modes[$n]))
   $unchanged=$old.Count -eq 1 -and $current.PathName -ceq $old[0].path
   if(-not ($own -or $unchanged)){throw 'SCM registration changed outside this installation; no service stopped'}
  }}
  foreach($n in $names){StopOwned $n}
  foreach($rel in $files){$f=Join-Path $root $rel;if($r.files -contains $rel){Copy-Item -LiteralPath (Join-Path $journal $rel) -Destination $f -Force}else{if(Test-Path -LiteralPath $f){Remove-Item -LiteralPath $f}}}
  foreach($n in $names){
   $old=@($r.services|Where-Object name -eq $n);$current=Svc $n
   if($old.Count){
    if(-not $current){throw 'Existing service disappeared during recovery; retained journal'}
    $o=$old[0];$mode=if($o.start -eq 'Auto'){'Automatic'}else{$o.start}
    $result=Invoke-CimMethod -InputObject $current -MethodName Change -Arguments @{PathName=[string]$o.path;DisplayName=[string]$o.display;StartMode=[string]$mode}
    if($result.ReturnValue -ne 0){throw 'SCM configuration recovery failed'}
    & $sc sdset $n $o.sddl|Out-Null;if($LASTEXITCODE -ne 0){throw 'SCM ACL recovery failed'}
   }elseif($current){
    $image=Join-Path $root 'bin\marko-interconnect-dispatcher-client.exe'
    if($current.PathName -cne ('"'+$image+'" '+$modes[$n]) -and $current.PathName -cne ($image+' '+$modes[$n])){throw 'Refusing to delete a foreign service registration'}
    & $sc delete $n|Out-Null;if($LASTEXITCODE -ne 0){throw 'Cannot remove incomplete own registration'}
   }
  }
  foreach($n in @('MarkoV1WireGuard','MarkoV1Forward','MarkoManager')){if(@($r.services|Where-Object {$_.name -eq $n -and $_.running}).Count){Start-Service -Name $n}}
  Remove-Item -LiteralPath $journal -Recurse;'restored'
 }
 'commit'{if(Test-Path -LiteralPath $journal){Remove-Item -LiteralPath $journal -Recurse};'committed'}
 default {throw 'unknown transaction operation'}
}
