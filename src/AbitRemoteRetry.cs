using System;
using System.Threading.Tasks;

namespace ABiT.AttendedSupport {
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
