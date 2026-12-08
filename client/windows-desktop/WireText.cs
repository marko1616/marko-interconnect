using System.Text;
namespace MarkoDesktop {
public static class WireText {
 public static string Ascii(string serialized){var b=new StringBuilder();foreach(char c in serialized){if(c>127)b.Append("\\u"+((int)c).ToString("x4"));else b.Append(c);}return b.ToString();}
}
}
