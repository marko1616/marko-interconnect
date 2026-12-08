# BUILD HOST ONLY. Produces a regular x64 .NET Framework executable; never shipped.
param([Parameter(Mandatory=$true)][string]$References,[Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference='Stop'
Add-Type -Path (Join-Path $PSHOME 'Microsoft.CodeAnalysis.dll')
Add-Type -Path (Join-Path $PSHOME 'Microsoft.CodeAnalysis.CSharp.dll')
$trees=[Microsoft.CodeAnalysis.SyntaxTree[]]@(Get-ChildItem $PSScriptRoot -Filter '*.cs' | Sort-Object Name | ForEach-Object {
 [Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText([IO.File]::ReadAllText($_.FullName),[Microsoft.CodeAnalysis.CSharp.CSharpParseOptions]::Default,$_.Name,[Text.Encoding]::UTF8)
})
$refs=[Microsoft.CodeAnalysis.MetadataReference[]]@(Get-ChildItem $References -Filter '*.dll' | Where-Object {$_.Name -notin @('System.EnterpriseServices.Wrapper.dll','System.EnterpriseServices.Thunk.dll')} | ForEach-Object {[Microsoft.CodeAnalysis.MetadataReference]::CreateFromFile($_.FullName)})
$options=[Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions]::new([Microsoft.CodeAnalysis.OutputKind]::WindowsApplication).WithPlatform([Microsoft.CodeAnalysis.Platform]::X64).WithOptimizationLevel([Microsoft.CodeAnalysis.OptimizationLevel]::Release).WithDeterministic($true)
$c=[Microsoft.CodeAnalysis.CSharp.CSharpCompilation]::Create('interconn-client-ui',$trees,$refs,$options)
$f=[IO.File]::Create($Output)
try {$r=$c.Emit($f);if(-not $r.Success){throw (($r.Diagnostics|ForEach-Object ToString)-join "`n")}} finally {$f.Dispose()}
