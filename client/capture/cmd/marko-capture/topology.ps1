$ErrorActionPreference='Stop'
$all=@(Get-NetAdapter -IncludeHidden)
$physical=@(Get-NetAdapter -Physical)
$links=@{}
$warnings=@()
if(Get-Command Get-VMSwitch -ErrorAction SilentlyContinue){
 try {
  $switches=@(Get-VMSwitch -SwitchType External)
  $hostNics=@(Get-VMNetworkAdapter -ManagementOS)
  foreach($h in $hostNics){
   $s=@($switches | Where-Object {$_.Id -eq $h.SwitchId})
   if($s.Count -ne 1){continue}
   $n=@($all | Where-Object {$_.MacAddress.Replace('-','') -eq $h.MacAddress -and -not $_.HardwareInterface})
   $members=@($physical | Where-Object {$s[0].NetAdapterInterfaceDescriptions -contains $_.InterfaceDescription -or $s[0].NetAdapterInterfaceDescription -eq $_.InterfaceDescription})
   if($n.Count -eq 1 -and $members.Count -gt 0){$links[[string]$n[0].ifIndex]=@($members | ForEach-Object {[uint32]$_.ifIndex})}
  }
 } catch {$warnings+=('Hyper-V association: '+$_.Exception.Message)}
}
$rows=@(foreach($a in $all){
 $i=$a.ifIndex
 $v4=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike '169.254.*'}).Count -gt 0
 $v6=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object {$_.AddressState -eq 'Preferred' -and $_.IPAddress -notlike 'fe80:*'}).Count -gt 0
 $v4=$v4 -and (@(Get-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object {$_.NextHop -ne '0.0.0.0' -and $_.State -ne 'Dead'}).Count -gt 0)
 $v6=$v6 -and (@(Get-NetRoute -InterfaceIndex $i -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Where-Object {$_.NextHop -ne '::' -and $_.State -ne 'Dead'}).Count -gt 0)
 $linked=$links.ContainsKey([string]$i)
 @{name=$a.Name;index=[uint32]$i;guid=$a.InterfaceGuid.ToString();up=($a.Status -eq 'Up');physical=($physical.ifIndex -contains $i);ipv4=$v4;ipv6=$v6;external=$linked;management_os=$linked;members=@(if($linked){$links[[string]$i]})}
})
$stale=@($all | Where-Object {$_.Name -like 'Marko-*' -or $_.Name -eq 'MarkoV1ForwardTun'} | ForEach-Object {$_.Name})
$collision=@(Get-NetIPAddress | Where-Object {$_.IPAddress -like '172.31.255.*' -or $_.IPAddress -like 'fd7a:6d61:726b:ffff:*'} | ForEach-Object {$_.InterfaceAlias})
@{adapters=$rows;stale=$stale;collision=$collision;warnings=$warnings}|ConvertTo-Json -Depth 6 -Compress
