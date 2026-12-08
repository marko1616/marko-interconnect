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
 // Missing graph evidence is not proof of a bad L3 path. Only known host-vNIC
 // components may be explicitly tested; positive evidence of a tunnel/cycle still rejects.
 public static bool ManualCandidate(AdapterEvidence a,AdapterEvidence[] all){
  if(!a.Up||!(a.IPv4||a.IPv6)||!Supported(a)||!NonTunnel(a))return false;
  var proof=Associate(a,all);
  if(proof.Verified||!(proof.Reason=="stack-member-missing"||proof.Reason=="no-supported-lower-layer-proof"||proof.Reason=="no-physical-member"))return false;
  var visiting=new HashSet<uint>();var by=all.ToDictionary(x=>x.Index);
  Func<uint,bool> safe=null;safe=id=>{AdapterEvidence x;if(!by.TryGetValue(id,out x))return true;
   if(!visiting.Add(id))return false;
   if(!x.Up||!NonTunnel(x)||(!x.Physical&&!Supported(x)))return false;
   foreach(uint child in x.Lower)if(!safe(child))return false;
   visiting.Remove(id);return true;};
  return safe(a.Index);
 }
 // Selection is distinct from automatic structural association.
 public static AdapterEvidence[] Choices(AdapterEvidence[] all){return all.Where(a=>a.Up&&(a.IPv4||a.IPv6)&&(Associate(a,all).Verified||ManualCandidate(a,all))).ToArray();}
 public static uint? AutomaticSelection(AdapterEvidence[] all){var c=Choices(all);return c.Length==1&&Associate(c[0],all).Verified?(uint?)c[0].Index:null;}
}
}
