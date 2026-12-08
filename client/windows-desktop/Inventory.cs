using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using System.Net;
using System.Security.Principal;
namespace MarkoDesktop {
static class Inventory {
 const string Net=@"\\.\root\StandardCimv2";
 static object Val(ManagementBaseObject o,string name){try{var p=o.Properties[name];return p==null?null:p.Value;}catch(ManagementException e){if(e.ErrorCode==ManagementStatus.NotFound)return null;throw;}}
 static string Text(ManagementBaseObject o,string n){return Convert.ToString(Val(o,n));}
 static uint Num(ManagementBaseObject o,string n){return Convert.ToUInt32(Val(o,n)??0);}
 static bool Bool(ManagementBaseObject o,string n){return Val(o,n) is bool&&(bool)Val(o,n);}
 static List<ManagementObject> Query(string ns,string query){
  Console.Error.WriteLine("MARKO_STAGE:原生 WMI 唯讀查詢 "+query.Split(' ').Last());
  var opts=new EnumerationOptions{ReturnImmediately=false,Rewindable=false,Timeout=TimeSpan.FromSeconds(10)};
  using(var search=new ManagementObjectSearcher(new ManagementScope(ns),new ObjectQuery(query),opts))
  using(var result=search.Get())return result.Cast<ManagementObject>().ToList();
 }
 static bool Address(ManagementBaseObject a,uint family){IPAddress ip;if(Num(a,"AddressFamily")!=family||Num(a,"AddressState")!=4||!IPAddress.TryParse(Text(a,"IPAddress"),out ip)||IPAddress.IsLoopback(ip))return false;
  if(family==23)return !ip.IsIPv6LinkLocal&&!ip.IsIPv6Multicast&&!ip.Equals(IPAddress.IPv6Any);var b=ip.GetAddressBytes();return b.Length==4&&b[0]!=0&&b[0]<224&&!(b[0]==169&&b[1]==254);}
 static bool Route(ManagementBaseObject r,uint family){return Text(r,"DestinationPrefix")== (family==2?"0.0.0.0/0":"::/0")&&Text(r,"NextHop")!=(family==2?"0.0.0.0":"::")&&Text(r,"NextHop")!="";}
 public static object Read(){
  var adapters=Query(Net,"SELECT * FROM MSFT_NetAdapter");var addresses=Query(Net,"SELECT * FROM MSFT_NetIPAddress");var routes=Query(Net,"SELECT * FROM MSFT_NetRoute");
  try{
   var model=adapters.Select(a=>new AdapterEvidence{Name=Text(a,"Name"),Index=Num(a,"InterfaceIndex"),Guid=Text(a,"InterfaceGuid"),Component=Text(a,"ComponentID"),InterfaceType=Num(a,"InterfaceType"),Physical=Bool(a,"HardwareInterface"),Up=Num(a,"InterfaceOperationalStatus")==1,Lower=(Val(a,"LowerLayerInterfaceIndices") as uint[])??new uint[0],IPv4=addresses.Any(x=>Num(x,"InterfaceIndex")==Num(a,"InterfaceIndex")&&Address(x,2))&&routes.Any(x=>Num(x,"InterfaceIndex")==Num(a,"InterfaceIndex")&&Route(x,2)),IPv6=addresses.Any(x=>Num(x,"InterfaceIndex")==Num(a,"InterfaceIndex")&&Address(x,23))&&routes.Any(x=>Num(x,"InterfaceIndex")==Num(a,"InterfaceIndex")&&Route(x,23))}).ToArray();
   var rows=new List<object>();var associations=new List<object>();
   foreach(var a in model){var proof=InventoryModel.Associate(a,model);bool linked=proof.Verified&&!a.Physical;
    // Existing wire fields carry the trusted uplink relationship; proof source is explicit.
    rows.Add(Json.Map("name",a.Name,"index",a.Index,"guid",a.Guid,"up",a.Up,"physical",a.Physical&&proof.Verified,"ipv4",a.IPv4,"ipv6",a.IPv6,"external",false,"management_os",false,"stack_verified",linked,"manual_candidate",InventoryModel.ManualCandidate(a,model),"association_reason",proof.Reason,"members",proof.Members,"component_id",a.Component,"lower_indices",a.Lower));
    if(!a.Physical)associations.Add(Json.Map("reason",proof.Reason,"host_indices",new[]{a.Index},"physical_indices",proof.Members));
   }
   bool elevated=new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
   var stale=model.Where(a=>a.Name.StartsWith("Marko-",StringComparison.OrdinalIgnoreCase)||a.Name=="MarkoV1ForwardTun").Select(a=>a.Name).ToArray();
   var collision=addresses.Where(a=>Text(a,"IPAddress").StartsWith("172.31.255.")||Text(a,"IPAddress").StartsWith("fd7a:6d61:726b:ffff:",StringComparison.OrdinalIgnoreCase)).Select(a=>Text(a,"InterfaceAlias")).Distinct().ToArray();
   return Json.Map("adapters",rows,"stale",stale,"collision",collision,"warnings",new[]{"關聯來自 MSFT_NetAdapter 的介面 GUID／PnP ComponentID／LowerLayerInterfaceIndices；不是 MAC 或路由推測。已知主機 vNIC 缺少堆疊成員時列為手動候選；不是自動確認，套用前須通過綁定資料探測。"},"probe",Json.Map("elevated",elevated,"hyperv","native-interface-stack","external_switches",null,"management_adapters",model.Count(a=>String.Equals(a.Component,"vms_mp",StringComparison.OrdinalIgnoreCase)),"associations",associations));
  }finally{foreach(var a in adapters.Concat(addresses).Concat(routes))a.Dispose();}
 }
}
}
