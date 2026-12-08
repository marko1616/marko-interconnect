using System;
using System.Collections.Generic;
using System.Linq;
namespace MarkoDesktop {
// Provider evidence is not a user assertion. No name, MAC, or default route is an identity.
public sealed class AdapterEvidence {
 public string Name="",Guid="",Component="";public uint Index,InterfaceType;public bool Physical,Up,IPv4,IPv6;public uint[] Lower=new uint[0];
}
public sealed class Association {
 public string Reason;public uint[] Members=new uint[0];public bool Verified;
}
public static class InventoryModel {
 static bool Supported(AdapterEvidence a){return String.Equals(a.Component,"vms_mp",StringComparison.OrdinalIgnoreCase)||String.Equals(a.Component,"ms_bridge",StringComparison.OrdinalIgnoreCase);}
 static bool NonTunnel(AdapterEvidence a){return a.InterfaceType!=131&&a.InterfaceType!=24&&a.InterfaceType!=53;}
 public static Association Associate(AdapterEvidence selected,AdapterEvidence[] all){
  if(all.GroupBy(a=>a.Index).Any(g=>g.Key==0||g.Count()!=1))return new Association{Reason="duplicate-interface-index"};
  System.Guid selectedGuid;if(!System.Guid.TryParse(selected.Guid,out selectedGuid)||selectedGuid==System.Guid.Empty||all.Count(x=>String.Equals(x.Guid,selected.Guid,StringComparison.OrdinalIgnoreCase))!=1)return new Association{Reason="interface-guid-ambiguous"};
  if(!NonTunnel(selected))return new Association{Reason="tunnel-or-loopback-interface"};
  if(selected.Physical)return new Association{Verified=true,Reason="hardware-interface"};
  if(!Supported(selected))return new Association{Reason="unsupported-virtual-component"};
  var by=all.ToDictionary(a=>a.Index);var visiting=new HashSet<uint>();var leaves=new HashSet<uint>();string reason=null;
  Func<uint,bool> walk=null;walk=id=>{
   AdapterEvidence a;System.Guid guid;
   if(!by.TryGetValue(id,out a)){reason="stack-member-missing";return false;}
   if(!System.Guid.TryParse(a.Guid,out guid)||guid==System.Guid.Empty||all.Count(x=>String.Equals(x.Guid,a.Guid,StringComparison.OrdinalIgnoreCase))!=1){reason="stack-interface-guid-ambiguous";return false;}
   if(!NonTunnel(a)||!a.Up){reason="stack-member-down-or-tunnel";return false;}
   if(!visiting.Add(id)){reason="interface-stack-cycle";return false;}
   if(a.Physical){leaves.Add(id);visiting.Remove(id);return true;}
   if(!Supported(a)||a.Lower.Length==0){reason="no-supported-lower-layer-proof";return false;}
   if(a.Lower.Distinct().Count()!=a.Lower.Length){reason="duplicate-stack-member";return false;}
   foreach(uint child in a.Lower)if(!walk(child))return false;
   visiting.Remove(id);return true;
  };
  bool good=walk(selected.Index)&&leaves.Count>0;
  return new Association{Verified=good,Reason=good?"verified-native-interface-stack":reason??"no-physical-member",Members=good?leaves.OrderBy(x=>x).ToArray():new uint[0]};
 }
 // Usability is evaluated after structural trust, never used to break an identity tie.
 public static AdapterEvidence[] Choices(AdapterEvidence[] all){return all.Where(a=>a.Up&&(a.IPv4||a.IPv6)&&Associate(a,all).Verified).ToArray();}
 public static uint? AutomaticSelection(AdapterEvidence[] all){var c=Choices(all);return c.Length==1?(uint?)c[0].Index:null;}
}
}
