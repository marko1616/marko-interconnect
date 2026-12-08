param([Parameter(Mandatory=$true)][string]$Library)
$ErrorActionPreference='Stop'
Add-Type -Path $Library
$source=Get-Content -Raw "$PSScriptRoot/../windows-desktop/PortableLog.cs"
$refs=@(Get-ChildItem "$PSHOME/ref/*.dll"|ForEach-Object FullName)+@($Library)
Add-Type -ReferencedAssemblies $refs -TypeDefinition ($source+@'
public class LogTest {
 public static void Run(string path){
  var l=new MarkoDesktop.PortableLog(path,700,2);
  for(int i=0;i<120;i++)l.Write("INFO","test","sample","line\n"+i,System.DateTime.UtcNow);
  l.Write("DEBUG","test","unexpected","hidden",System.DateTime.UtcNow);
  l.Write("ERROR","test","last","failure",System.DateTime.UtcNow);l.Close();
 }
}
'@)
$d=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
[LogTest]::Run($d)
$files=@(Get-ChildItem $d -File)
if($files.Count -ne 3){throw "Expected current and two archives, found $($files.Count)"}
$rows=@($files|ForEach-Object {Get-Content $_.FullName|ForEach-Object {$_|ConvertFrom-Json}})
if('unexpected' -in $rows.event -or 'last' -notin $rows.event -or !$rows[0].timestamp){throw "Invalid JSON lines or threshold"}
Write-Output "PASS: NLog JSON lines, severity filter, rotation, two retained archives."
