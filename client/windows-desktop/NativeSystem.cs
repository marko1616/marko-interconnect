using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
namespace MarkoDesktop {
static class NativeSystem {
 public static string Run(Dictionary<string,object> p){
  switch(Json.Text(p,"op")){
   case "machine":using(var k=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography",false)){string id=Convert.ToString(k==null?null:k.GetValue("MachineGuid"));Guid g;if(!Guid.TryParse(id,out g)||g==Guid.Empty)throw new InvalidOperationException("Unable to read local machine identity; no reusable credential was saved");return g.ToString("D");}
   case "root":return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"MarkoDesktop");
   case "protect-user":return Convert.ToBase64String(ProtectedData.Protect(Convert.FromBase64String(Json.Text(p,"data")),null,DataProtectionScope.CurrentUser));
   case "unprotect-user":return Convert.ToBase64String(ProtectedData.Unprotect(Convert.FromBase64String(Json.Text(p,"data")),null,DataProtectionScope.CurrentUser));
   case "admin":return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)?"true":"false";
   case "sid":return WindowsIdentity.GetCurrent().User.Value;
   case "protect":return Convert.ToBase64String(ProtectedData.Protect(Convert.FromBase64String(Json.Text(p,"data")),null,DataProtectionScope.LocalMachine));
   case "unprotect":return Convert.ToBase64String(ProtectedData.Unprotect(Convert.FromBase64String(Json.Text(p,"data")),null,DataProtectionScope.LocalMachine));
   default:throw new InvalidOperationException("Unsupported native query operation");
  }
 }
}
}
