using System;
using System.IO;
namespace MarkoDesktop {
// Only persisted preferences travel. OS identity/credential acceptance is a new runtime validation.
public static class PortableLayout {
 public static string Root(string executable){if(!Path.IsPathRooted(executable))throw new ArgumentException("absolute executable required");return Path.GetDirectoryName(Path.GetFullPath(executable));}
 public static string Data(string executable,string leaf){if(Path.GetFileName(leaf)!=leaf||String.IsNullOrEmpty(leaf)||leaf=="."||leaf=="..")throw new ArgumentException("single data filename required");return Path.Combine(Root(executable),"data",leaf);}
 public static string PreferenceBase(string input){Uri u;return Uri.TryCreate(input,UriKind.Absolute,out u)&&u.Scheme=="https"&&u.UserInfo==""&&u.Query==""&&u.Fragment==""?u.ToString():"";}
}
}
