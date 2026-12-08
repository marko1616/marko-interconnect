using System;
using System.IO;
using System.Text;
using NLog;
using NLog.Config;
using NLog.Layouts;
using NLog.Targets;
namespace MarkoDesktop {
sealed class PortableLog {
 readonly LogFactory factory=new LogFactory();
 readonly Logger logger;
 public PortableLog(string folder,long size=4194304,int archives=5){
  var layout=new JsonLayout();
  foreach(var field in new[]{new[]{"timestamp","${date:universalTime=true:format=o}"},new[]{"level","${level:uppercase=true}"},new[]{"component","${event-properties:item=component}"},new[]{"event","${event-properties:item=event}"},new[]{"message","${message}"}})
   layout.Attributes.Add(new JsonAttribute(field[0],field[1]));
  var target=new FileTarget("rolling"){FileName=Path.Combine(folder,"interconn-client.jsonl"),Encoding=new UTF8Encoding(false),Layout=layout,ArchiveAboveSize=size,MaxArchiveFiles=archives,ArchiveEvery=FileArchivePeriod.Day,ArchiveSuffixFormat=".{1:yyyyMMdd}.{0:000}"};
  var cfg=new LoggingConfiguration(factory);cfg.AddRule(LogLevel.Trace,LogLevel.Fatal,target);factory.Configuration=cfg;logger=factory.GetLogger("interconn-client");
 }
 public string Threshold="Info";
 public bool Enabled(string level){return !Threshold.Equals("Off",StringComparison.OrdinalIgnoreCase)&&LogLevel.FromString(level).Ordinal>=LogLevel.FromString(Threshold).Ordinal;}
 public void Write(string level,string component,string name,string message,DateTime utc){if(!Enabled(level))return;
  var ev=new LogEventInfo(LogLevel.FromString(level),logger.Name,message){TimeStamp=utc};ev.Properties["component"]=component;ev.Properties["event"]=name;logger.Log(ev);}
 public void Close(){factory.Shutdown();}
}
}
