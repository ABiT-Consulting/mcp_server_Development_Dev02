using System;
using System.Drawing;
using System.Threading.Tasks;

namespace ABiT.AttendedSupport {
 internal sealed class ClientLayout {
  internal readonly Rectangle[] Bounds;
  internal readonly Size Canvas;
  internal readonly double Scale;
  internal readonly bool Wide;
  internal ClientLayout(int width,int height,int dpi){
   // RDP can report a DPI below 96. Scale text and bounds once, in the same units.
   double preferred=Math.Clamp(dpi/96d,1,3);
   double fit=Math.Max(1,Math.Min(width/480d,height/490d));
   Scale=Math.Min(fit,Math.Max(preferred,Math.Min(1.65,Math.Min(width/1000d,height/540d))));
   int w=Math.Max(480,(int)Math.Floor(width/Scale)),h=Math.Max(490,(int)Math.Floor(height/Scale));
   Wide=w>=940;
   int px(int n)=>(int)Math.Round(n*Scale);
   Rectangle box(int x,int y,int a,int b)=>Rectangle.FromLTRB(px(x),px(y),px(x+a),px(y+b));
   Canvas=new Size(px(w),px(h));
   int pad=Math.Clamp(w/24,20,64),inner=w-2*pad;
   int col=Wide?(inner-64)/2:inner;
   int top=Wide?Math.Max(105,(h-250)/2):90+Math.Min(60,(h-490)/4);
   int rx=Wide?w-pad-col:pad,ry=Wide?top:top+235;
   int half=(col-14)/2;
   Bounds=new[]{
    box(pad,18,inner-150,50),box(w-pad-132,22,132,40),
    box(pad,top,col,30),box(pad,top+34,col-115,56),box(pad+col-105,top+40,105,40),
    box(pad,top+94,col,48),box(pad,top+142,col,26),
    box(pad,top+172,half,42),box(pad+half+14,top+172,half,42),
    Wide?box(w/2,top,1,214):box(pad,top+224,inner,1),
    box(rx,ry,col,34),box(rx,ry+42,col-150,42),box(rx,ry+89,col,34),box(rx+col-136,ry+42,136,42)
   };
  }
 }
 internal static class PeerId {
  internal static string Parse(string input,string own){
   string value=(input??"").Replace(" ","").Replace("-","");
   if(value.Length!=9||value==own)return null;
   foreach(char c in value)if(c<'0'||c>'9')return null;
   return value;
  }
 }
 internal static class RegistrationRetry {
  // A completed registration does not establish a support session; consent is still required.
  // The server expires any unused ID. Never retry an explicit rate limit or auth rejection.
  internal static async Task<T> Run<T>(Func<Task<T>> attempt,Func<Exception,bool> retry,Action<int,Exception> onRetry,Func<bool> current,Func<int,Task> delay){
   for(int n=1;;n++){
    if(!current())throw new OperationCanceledException();
    try{
     var result=await attempt();
     if(!current())throw new OperationCanceledException();
     return result;
    }catch(Exception ex) when(n<5&&current()&&retry(ex)){
     onRetry(n+1,ex);
     await delay(350*n);
    }
   }
  }
 }
}
