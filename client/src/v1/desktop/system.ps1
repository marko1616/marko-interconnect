$ErrorActionPreference='Stop'
[Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$p=[Console]::In.ReadToEnd()|ConvertFrom-Json
$root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'MarkoDesktop'
function Protected($path){
 if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse point in protected installation'}
 $acl=Get-Acl -LiteralPath $path
 $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
 if($owner -notin @('S-1-5-18','S-1-5-32-544')){throw 'Installation directory has an untrusted owner; nothing changed'}
 if(-not $acl.AreAccessRulesProtected){throw 'Installation ACL is not protected; nothing changed'}
 foreach($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
  if($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ([int]$r.FileSystemRights -band 0xD0156)){throw 'Installation directory writable by another principal'}
 }
}
function MakeDir($path,$read){
 if(Test-Path -LiteralPath $path){Protected $path;return}
 $d=New-Object Security.AccessControl.DirectorySecurity
 $d.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'+$(if($read){'(A;OICI;0x1200a9;;;BU)'}else{''}))
 [IO.Directory]::CreateDirectory($path,$d)|Out-Null
 Protected $path
}
switch($p.op){
 'root' {$root}
 'sid' {[Security.Principal.WindowsIdentity]::GetCurrent().User.Value}
 'protect' {Add-Type -AssemblyName System.Security;[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Convert]::FromBase64String($p.data),$null,[Security.Cryptography.DataProtectionScope]::LocalMachine))}
 'unprotect' {Add-Type -AssemblyName System.Security;[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($p.data),$null,[Security.Cryptography.DataProtectionScope]::LocalMachine))}
 'prepare' {MakeDir $root $true;MakeDir (Join-Path $root 'private') $false;MakeDir (Join-Path $root 'public') $true;MakeDir (Join-Path $root 'bin') $true; 'ok'}
 'verify' {Protected $root;Protected (Join-Path $root 'private');Protected (Join-Path $root 'bin');'ok'}
 'acl' {
  if($p.sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$'){throw 'invalid operator SID'}
  # Query configuration/status, enumerate/interrogate, start/stop; no CHANGE_CONFIG/DELETE.
  foreach($n in @('MarkoV1Forward','MarkoV1WireGuard','MarkoManager')){
   $sd='D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRPWP;;;'+$p.sid+')'
   & (Join-Path ([Environment]::GetFolderPath('System')) 'sc.exe') sdset $n $sd | Out-Null
   if($LASTEXITCODE -ne 0){throw 'Cannot grant bounded service control'}
  };'ok'
 }
 default {throw 'unknown protected operation'}
}
