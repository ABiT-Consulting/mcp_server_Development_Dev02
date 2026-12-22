using System;
using System.Threading.Tasks;
using ABiT.AttendedSupport;

static class Tests {
 static async Task Main(){
  if(PeerId.Parse("123 456-789",null)!="123456789"||PeerId.Parse("123456789","123456789")!=null)throw new Exception("Peer ID handling");
  foreach(var bad in new[]{"","12345678","1234567890","12345678x","12345678'","１２３４５６７８９"})if(PeerId.Parse(bad,null)!=null)throw new Exception("Invalid peer ID");
  int layouts=0;
  foreach(int dpi in new[]{48,96,120,144,192,240})
  foreach(var (w,h) in new[]{(400,360),(480,490),(600,540),(800,600),(1024,768),(1340,700),(1366,768),(1920,1080),(3840,2160)}){
   var layout=new ClientLayout(w,h,dpi);layouts++;
   var boxes=layout.Bounds;
   for(int i=0;i<boxes.Length;i++){
    var r=boxes[i];
    if(r.Width<=0||r.Height<=0||r.X<0||r.Y<0||r.Right>layout.Canvas.Width||r.Bottom>layout.Canvas.Height)throw new Exception("Clipped "+i);
    for(int j=0;j<i;j++)if(r.IntersectsWith(boxes[j]))throw new Exception("Overlap "+i+" "+j);
   }
   if(boxes[7].Height<40||boxes[7].Width<165||boxes[11].Width<245||layout.Scale<1)throw new Exception("Undersized controls");
   if(w==1340&&dpi<=120&&!layout.Wide)throw new Exception("RDP maximize did not expand");
  }
  Console.WriteLine($"PASS: {layouts} window and DPI combinations");
  int n=0,notified=0;
  var id=await RegistrationRetry.Run<string>(()=>{n++;return n<4?Task.FromException<string>(new TimeoutException()):Task.FromResult("123456789");},ex=>ex is TimeoutException,(a,e)=>notified++,()=>true,ms=>Task.CompletedTask);
  if(n!=4||notified!=3||id!="123456789")throw new Exception("Transient retry failed");
  n=0;
  try{await RegistrationRetry.Run<string>(()=>{n++;return Task.FromException<string>(new UnauthorizedAccessException());},ex=>ex is TimeoutException,(a,e)=>{},()=>true,ms=>Task.CompletedTask);throw new Exception("Expected deny");}catch(UnauthorizedAccessException){}
  if(n!=1)throw new Exception("Auth rejection retried");
  n=0;bool current=true;
  try{await RegistrationRetry.Run<string>(()=>{n++;return Task.FromException<string>(new TimeoutException());},ex=>ex is TimeoutException,(a,e)=>current=false,()=>current,ms=>Task.CompletedTask);throw new Exception("Expected cancelled");}catch(OperationCanceledException){}
  if(n!=1)throw new Exception("Local stop retried");
  n=0;
  try{await RegistrationRetry.Run<string>(()=>{n++;return Task.FromException<string>(new TimeoutException());},ex=>ex is TimeoutException,(a,e)=>{},()=>true,ms=>Task.CompletedTask);throw new Exception("Expected exhausted");}catch(TimeoutException){}
  if(n!=5)throw new Exception("Retry limit wrong");
  Console.WriteLine("PASS: recovery, authorization fail-closed, local cancellation, bounded attempts");
 }
}
