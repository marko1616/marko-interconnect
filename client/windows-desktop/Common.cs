using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;
namespace MarkoDesktop {
static class Json {
 public static readonly JavaScriptSerializer Codec=new JavaScriptSerializer{MaxJsonLength=1048576,RecursionLimit=48};
 public static Dictionary<string,object> Obj(object o){return o as Dictionary<string,object> ?? new Dictionary<string,object>();}
 public static object Get(object o,string k){object v;return Obj(o).TryGetValue(k,out v)?v:null;}
 public static string Text(object o,string k){return Convert.ToString(Get(o,k));}
 public static bool Yes(object o,string k){return Get(o,k) is bool && (bool)Get(o,k);}
 public static int Num(object o,string k,int fallback=0){object v=Get(o,k);if(v==null)return fallback;try{return Convert.ToInt32(v);}catch{return fallback;}}
 public static object[] Arr(object o){var e=o as IEnumerable;return e==null||o is string?new object[0]:e.Cast<object>().ToArray();}
 public static Dictionary<string,object> Map(params object[] args){var d=new Dictionary<string,object>();for(int i=0;i<args.Length;i+=2)d.Add((string)args[i],args[i+1]);return d;}
 // ASCII JSON escapes preserve Unicode with Framework's inherited stdin encoding.
 public static string Wire(object value){return WireText.Ascii(Codec.Serialize(value));}
 public static object Read(string s){return Codec.DeserializeObject(s.TrimStart('\uFEFF'));}
}
static class Program {
 [STAThread] static int Main(string[] args){
  try {
   if(args.Length==1&&(args[0]=="--inventory"||args[0]=="--system")){
    Console.SetIn(new StreamReader(Console.OpenStandardInput(),new UTF8Encoding(false,true)));
    Console.SetOut(new StreamWriter(Console.OpenStandardOutput(),new UTF8Encoding(false)){AutoFlush=true});
    Console.SetError(new StreamWriter(Console.OpenStandardError(),new UTF8Encoding(false)){AutoFlush=true});
   }
   if(args.Length==1&&args[0]=="--inventory"){Console.Write(Json.Codec.Serialize(Inventory.Read()));return 0;}
   if(args.Length==1&&args[0]=="--system"){Console.Write(NativeSystem.Run(Json.Obj(Json.Read(Console.In.ReadToEnd()))));return 0;}
   if(args.Length==2&&args[0]=="--ui"){
    var backend=Path.GetFullPath(args[1]);
    if(!String.Equals(Path.GetFileName(backend),"interconn-client.exe",StringComparison.OrdinalIgnoreCase)||!File.Exists(backend))throw new InvalidOperationException("GUI startup / companion interconn-client.exe not found");
    EmbeddedLog.Load();
    System.Windows.Forms.Application.EnableVisualStyles();System.Windows.Forms.Application.SetCompatibleTextRenderingDefault(false);
    System.Windows.Forms.Application.Run(new MainForm(backend));return 0;
   }
   throw new InvalidOperationException("Unsupported compiled desktop entry");
  }catch(Exception e){
   if(args.Length>0&&args[0]=="--ui")System.Windows.Forms.MessageBox.Show("GUI initialization failed: "+e.Message,"interconn-client",System.Windows.Forms.MessageBoxButtons.OK,System.Windows.Forms.MessageBoxIcon.Error);
   else Console.Error.WriteLine("Native query failed: "+e.GetType().Name+": "+e.Message);
   return 1;
  }
 }
}
}
