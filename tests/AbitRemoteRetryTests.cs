using System;
using System.Threading.Tasks;
using ABiT.AttendedSupport;

static class Tests {
 static async Task Main(){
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
