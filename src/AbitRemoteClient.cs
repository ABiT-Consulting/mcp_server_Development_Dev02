using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Diagnostics;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace ABiT.AttendedSupport {
 static class Program {
  [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
  [STAThread] static void Main(string[] args) {
   SetProcessDPIAware();
   Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
   string origin="https://mcp.abit.ai";
   if(args.Length==2 && args[0]=="--test-loopback") {
    Uri uri; if(!Uri.TryCreate(args[1],UriKind.Absolute,out uri)||uri.Scheme!="http"||uri.Host!="127.0.0.1"||uri.AbsolutePath!="/"||uri.UserInfo!=""||uri.Query!=""||uri.Fragment!="") return;
    origin=uri.GetLeftPart(UriPartial.Authority);
   } else if(args.Length!=0) return;
   ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
   Application.Run(new Client(origin));
  }
 }
 sealed class OperatorWindow : Form {
  const string GatewayOrigin="https://mcp.abit.ai";
  readonly WebView2 browser=new WebView2{Dock=DockStyle.Fill};
  readonly string peer;readonly bool input;
  bool submitted;
  public OperatorWindow(string target,bool control){
   peer=target;input=control;
   Text="ABiT Remote — "+peer;WindowState=FormWindowState.Maximized;StartPosition=FormStartPosition.CenterScreen;
   Controls.Add(browser);Shown+=async(s,e)=>await Open();
  }
  static bool Trusted(string url)=>Uri.TryCreate(url,UriKind.Absolute,out var u)&&u.GetLeftPart(UriPartial.Authority)==GatewayOrigin&&u.UserInfo=="";
  async Task Open(){
   try{
    browser.CreationProperties=new CoreWebView2CreationProperties{UserDataFolder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ABiT Remote","Viewer"),IsInPrivateModeEnabled=true};
    await browser.EnsureCoreWebView2Async();
    if(IsDisposed)return;
    var core=browser.CoreWebView2;
    core.Settings.IsPasswordAutosaveEnabled=false;core.Settings.IsGeneralAutofillEnabled=false;
    core.NavigationStarting+=(s,e)=>{if(!Trusted(e.Uri))e.Cancel=true;};
    core.NewWindowRequested+=(s,e)=>e.Handled=true;
    core.NavigationCompleted+=async(s,e)=>{
     if(IsDisposed||submitted||!Trusted(core.Source))return;
     if(!e.IsSuccess){MessageBox.Show(this,"Could not open ABiT Remote. Check your connection and retry.");return;}
     var path=new Uri(core.Source).AbsolutePath;
     if(path=="/"){core.Navigate(GatewayOrigin+"/attended");return;}
     if(path!="/attended"&&path!="/staff/attended")return;
     submitted=true;
     try{
      for(int i=0;i<100&&!IsDisposed;i++){
       var result=await core.ExecuteScriptAsync("(()=>{if(location.origin!=='https://mcp.abit.ai'||!['/attended','/staff/attended'].includes(location.pathname))return 'stop';let f=document.getElementById('request');if(!f||f.dataset.ready!=='yes')return 'wait';document.getElementById('id').value='"+peer+"';document.getElementById('control').checked="+(input?"true":"false")+";f.requestSubmit();return 'requested';})()");
       if(result!="\"wait\"")return;
       await Task.Delay(150);
      }
      if(!IsDisposed)MessageBox.Show(this,"Session not ready. Check sign-in and request the connection manually.");
     }catch(Exception){if(!IsDisposed)MessageBox.Show(this,"Request the connection manually in the session window.");}
    };
    core.Navigate(GatewayOrigin+"/attended");
   }catch(Exception ex){
    if(IsDisposed)return;
    if(ex is WebView2RuntimeNotFoundException){
     if(MessageBox.Show(this,"Microsoft Edge WebView2 Runtime is required for Connect. Open the Microsoft download page?","ABiT Remote",MessageBoxButtons.YesNo)==DialogResult.Yes)
      try{Process.Start(new ProcessStartInfo("https://developer.microsoft.com/microsoft-edge/webview2/"){UseShellExecute=true});}catch(Exception){}
    }else MessageBox.Show(this,"Cannot open the session window: "+ex.Message);
    Close();
   }
  }
 }
 sealed class Client : Form {
  readonly HttpClient http;

  readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer { Interval=350 };
  readonly Label status=new Label(), code=new Label(), operatorLabel=new Label();
  readonly Button start=new Button(), stop=new Button(), copy=new Button();
  string id,token,requestId; bool active,control,busy,stopping; int generation,transientFailures;
  readonly Stopwatch recovery=new Stopwatch();
  string phase="idle";
  Screen[] approvedScreens;
  int lastMonitor=-1,lastDisplayRevision=-1;
  bool capturePaused;
  [DllImport("user32.dll",SetLastError=true)] static extern IntPtr OpenInputDesktop(uint flags,bool inherit,uint access);
  [DllImport("user32.dll",SetLastError=true)] static extern bool CloseDesktop(IntPtr desktop);
  [DllImport("user32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern bool GetUserObjectInformation(IntPtr obj,int index,StringBuilder name,int length,out int needed);
  static bool NormalInputDesktop(){
   var desktop=OpenInputDesktop(0,false,1); // DESKTOP_READOBJECTS only; never switch or access secure desktop.
   if(desktop==IntPtr.Zero)return false;
   try{var name=new StringBuilder(128);return GetUserObjectInformation(desktop,2,name,name.Capacity*2,out _)&&String.Equals(name.ToString(),"Default",StringComparison.OrdinalIgnoreCase);}
   finally{CloseDesktop(desktop);}
  }
  static Screen[] CurrentScreens()=>Screen.AllScreens.OrderByDescending(s=>s.Primary).ThenBy(s=>s.DeviceName,StringComparer.Ordinal).ToArray();
  static bool SameScreens(Screen[] a,Screen[] b)=>a!=null&&a.Length==b.Length&&a.Zip(b,(x,y)=>x.DeviceName==y.DeviceName&&x.Bounds==y.Bounds&&x.Primary==y.Primary).All(x=>x);
  static int Number(Dictionary<string,object> m,string k,int fallback)=>m!=null&&m.TryGetValue(k,out var value)&&value is double d&&d>=0&&d<=Int32.MaxValue&&d==Math.Truncate(d)?(int)d:fallback;
  sealed class GatewayFailure:Exception { public readonly int Status; public readonly string Code; public GatewayFailure(int status,string code):base("HTTP "+status+" "+code){Status=status;Code=code;} }
  static string FailureCode(Exception ex){if(ex is GatewayFailure failure)return "HTTP "+failure.Status+" "+failure.Code;if(ex is Win32Exception win32)return "WIN32_"+win32.NativeErrorCode;if(ex is TaskCanceledException)return "NETWORK_TIMEOUT";if(ex is HttpRequestException)return "NETWORK_ERROR";return ex.GetType().Name;}
  static bool IsTransient(Exception ex)=>ex is TaskCanceledException||ex is HttpRequestException||(ex is GatewayFailure f&&(f.Status==408||f.Status==429||f.Status>=500));
  public Client(string origin) {
   http=new HttpClient(new SocketsHttpHandler { AllowAutoRedirect=false,UseCookies=false,ConnectTimeout=TimeSpan.FromSeconds(3),PooledConnectionIdleTimeout=TimeSpan.FromMinutes(2) }) { BaseAddress=new Uri(origin),Timeout=TimeSpan.FromSeconds(6),MaxResponseContentBufferSize=2000000 };
   SuspendLayout();
   Text="ABiT Remote — Attended Support";AutoScaleMode=AutoScaleMode.None;
   FormBorderStyle=FormBorderStyle.Sizable;MaximizeBox=true;MinimizeBox=true;
   StartPosition=FormStartPosition.CenterScreen;BackColor=Color.White;ForeColor=Color.FromArgb(20,38,65);
   ClientSize=new Size(600,540);MinimumSize=SizeFromClientSize(new Size(400,360));
   var heading=new Label{Text="ABiT Remote"};
   var caption=new Label{Text="Your temporary support ID"};
   code.Text="—";
   copy.Text="Copy ID";copy.Enabled=false;
   copy.Click+=(s,e)=>{if(id!=null)Clipboard.SetText(id);};
   status.Text="Start a support session to get an ID.";
   operatorLabel.AutoEllipsis=true;
   start.Text="Get support ID";start.Click+=async(s,e)=>await StartSession();
   stop.Text="STOP SHARING";stop.BackColor=Color.FromArgb(165,45,54);stop.ForeColor=Color.White;stop.FlatStyle=FlatStyle.Flat;stop.Enabled=false;stop.Click+=async(s,e)=>await EndSession("Sharing stopped.");
   var viewport=new Panel{Dock=DockStyle.Fill,AutoScroll=true};
   var panel=new Panel{BackColor=Color.White};
   var install=new Button{Text="Install"};
   var installedPath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs","ABiT Remote","ABiT.Remote.Client.exe");
   if(String.Equals(Environment.ProcessPath,installedPath,StringComparison.OrdinalIgnoreCase)){install.Text="Installed";install.Enabled=false;}
   install.Click+=(s,e)=>InstallClient(installedPath,install);
   var divider=new Panel{BackColor=Color.FromArgb(215,224,235)};
   var remote=new Label{Text="Connect to another PC"};
   var peer=new TextBox{AccessibleName="Remote support ID",PlaceholderText="9-digit support ID",AutoSize=false,MaxLength=15};
   var input=new CheckBox{Text="Request mouse and keyboard",AutoSize=false};
   var connect=new Button{Text="Connect",BackColor=Color.FromArgb(29,85,176),ForeColor=Color.White,FlatStyle=FlatStyle.Flat};
   connect.Click+=(s,e)=>{
    string target=PeerId.Parse(peer.Text,id);
    if(target==null){MessageBox.Show(this,"Enter a different PC’s 9-digit support ID.","ABiT Remote");peer.Focus();return;}
    if(!start.Enabled){MessageBox.Show(this,"Stop sharing before signing in to another PC.");return;}
    using(var viewer=new OperatorWindow(target,input.Checked))viewer.ShowDialog(this);
   };
   peer.KeyDown+=(s,e)=>{if(e.KeyCode==System.Windows.Forms.Keys.Enter){e.SuppressKeyPress=true;connect.PerformClick();}};
   var items=new Control[]{heading,install,caption,code,copy,status,operatorLabel,start,stop,divider,remote,peer,input,connect};
   foreach(var c in items)if(c is Label label)label.TextAlign=ContentAlignment.MiddleLeft;
   panel.Controls.AddRange(items);viewport.Controls.Add(panel);Controls.Add(viewport);
   var fonts=new List<Font>();int lastScale=-1;bool arranging=false;
   void Arrange(){
    if(arranging||WindowState==FormWindowState.Minimized||IsDisposed)return;
    arranging=true;panel.SuspendLayout();
    try{
     var layout=new ClientLayout(viewport.ClientSize.Width,viewport.ClientSize.Height,DeviceDpi);
     int scale=(int)Math.Round(layout.Scale*100);
     if(lastScale!=scale){
      var old=fonts;fonts=new List<Font>();
      Font Make(float size,FontStyle style=FontStyle.Regular){
       var font=new Font("Segoe UI",size*scale/100f,style,GraphicsUnit.Pixel);fonts.Add(font);return font;
      }
      panel.Font=Make(15);heading.Font=Make(30,FontStyle.Bold);code.Font=Make(35,FontStyle.Bold);
      remote.Font=Make(20,FontStyle.Bold);peer.Font=Make(19);lastScale=scale;
      foreach(var f in old)f.Dispose();
     }
     panel.Size=layout.Canvas;
     for(int n=0;n<items.Length;n++)items[n].Bounds=layout.Bounds[n];
    }finally{panel.ResumeLayout();arranging=false;}
   }
   viewport.Resize+=(s,e)=>Arrange();Shown+=(s,e)=>Arrange();DpiChanged+=(s,e)=>Arrange();
   Disposed+=(s,e)=>{foreach(var f in fonts)f.Dispose();};
   ResumeLayout(true);Arrange();
   timer.Tick+=async(s,e)=>await Tick();
   SystemEvents.SessionSwitch+=OnSessionSwitch;
   FormClosing+=(s,e)=>{generation++;active=false;control=false;timer.Stop();SystemEvents.SessionSwitch-=OnSessionSwitch;};
  }
  void InstallClient(string target,Button button){
   if(MessageBox.Show(this,"Install for your Windows account and add a Start Menu shortcut?"+Environment.NewLine+target,"Install ABiT Remote",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return;
   var temp=target+"."+Guid.NewGuid().ToString("N")+".tmp";
   try{
    var folder=Path.GetDirectoryName(target);Directory.CreateDirectory(folder);
    File.Copy(Environment.ProcessPath,temp,false);
    File.Move(temp,target,true);
    dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true));
    dynamic shortcut=shell.CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs),"ABiT Remote.lnk"));
    shortcut.TargetPath=target;shortcut.WorkingDirectory=folder;shortcut.Arguments="";shortcut.Save();
    button.Text="Installed";button.Enabled=false;
    MessageBox.Show(this,"ABiT Remote is available from Start Menu. You can keep using this window.");
   }catch(Exception ex){MessageBox.Show(this,"Installation did not finish. Close any installed copy and retry."+Environment.NewLine+ex.Message,"ABiT Remote");}
   finally{try{File.Delete(temp);}catch(IOException){}catch(UnauthorizedAccessException){}}
  }
  void OnSessionSwitch(object sender,SessionSwitchEventArgs e) {
   if(e.Reason==SessionSwitchReason.SessionLock||e.Reason==SessionSwitchReason.SessionLogoff||e.Reason==SessionSwitchReason.RemoteDisconnect||e.Reason==SessionSwitchReason.ConsoleDisconnect) {
    if(IsHandleCreated&&!IsDisposed) BeginInvoke(new Action(async()=>await EndSession("Windows session changed. Sharing stopped.")));
   }
  }
  Dictionary<string,object> Map(params object[] pairs){var m=new Dictionary<string,object>();for(int i=0;i<pairs.Length;i+=2)m[(string)pairs[i]]=pairs[i+1];return m;}
  string Str(Dictionary<string,object> m,string k){object v;return m!=null&&m.TryGetValue(k,out v)?v as string:null;}
  bool Bool(Dictionary<string,object> m,string k){object v;return m!=null&&m.TryGetValue(k,out v)&&v is bool&&(bool)v;}
  async Task<Dictionary<string,object>> Post(string path,Dictionary<string,object> body,string secret) {
   using(var req=new HttpRequestMessage(HttpMethod.Post,path)) {
    if(secret!=null)req.Headers.Authorization=new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer",secret);
    req.Content=new StringContent(JsonSerializer.Serialize(body),Encoding.UTF8,"application/json");
    using(var result=await http.SendAsync(req)) {
     var raw=await result.Content.ReadAsStringAsync();
     if(!result.IsSuccessStatusCode){
      string errorCode="GATEWAY_ERROR";
      try{using(var errorDoc=JsonDocument.Parse(raw)){if(errorDoc.RootElement.TryGetProperty("error",out var err)&&err.ValueKind==JsonValueKind.Object&&err.TryGetProperty("code",out var value)&&value.ValueKind==JsonValueKind.String){var candidate=value.GetString();if(candidate!=null&&candidate.Length<=64&&candidate.All(ch=>Char.IsUpper(ch)||Char.IsDigit(ch)||ch=='_'))errorCode=candidate;}}}catch(JsonException){}
      throw new GatewayFailure((int)result.StatusCode,errorCode);
     }if(raw.Length>2000000)throw new InvalidOperationException("Oversized response");
     using(var doc=JsonDocument.Parse(raw))return ConvertElement(doc.RootElement) as Dictionary<string,object>;
    }
   }
  }
  static object ConvertElement(JsonElement e){
   switch(e.ValueKind){
    case JsonValueKind.Object: return e.EnumerateObject().ToDictionary(p=>p.Name,p=>ConvertElement(p.Value));
    case JsonValueKind.Array: return e.EnumerateArray().Select(ConvertElement).ToArray();
    case JsonValueKind.String: return e.GetString();
    case JsonValueKind.True: return true;
    case JsonValueKind.False: return false;
    case JsonValueKind.Number: return e.GetDouble();
    default:return null;
   }
  }
  string PathFor(string host,string action){if(host==null||host.Length!=9||!host.All(Char.IsDigit))throw new InvalidOperationException("Invalid support ID");return "/attended-host/"+host+"/"+action;}
  async Task StartSession() {
   if(busy||stopping||id!=null)return;
   busy=true;int g=++generation;start.Enabled=false;stop.Enabled=true;
   status.Text="Connecting to ABiT Remote…";
   try{
    var r=await RegistrationRetry.Run(
      ()=>Post("/attended-host/register",Map(),null),
      ex=>IsTransient(ex)&&!(ex is GatewayFailure f&&f.Status==429),
      (attempt,ex)=>{if(g==generation)status.Text="Network interrupted ("+FailureCode(ex)+"). Retrying "+attempt+"/5…";},
      ()=>g==generation&&!IsDisposed&&!Disposing,
      delay=>Task.Delay(delay));
    if(g!=generation||IsDisposed||Disposing)return;
    id=Str(r,"id");token=Str(r,"token");
    if(id==null||id.Length!=9||!id.All(Char.IsDigit)||token==null||token.Length!=43)throw new InvalidOperationException("Invalid registration");
    code.Text=id.Substring(0,3)+" "+id.Substring(3,3)+" "+id.Substring(6);
    copy.Enabled=true;stop.Enabled=true;status.Text="Share this ID with your trusted support representative.";timer.Start();
   }catch(Exception ex){if(g==generation&&!IsDisposed&&!Disposing)Reset("Connection failed: "+FailureCode(ex));}finally{busy=false;}
  }
  void Reset(string message){active=false;control=false;approvedScreens=null;lastMonitor=-1;lastDisplayRevision=-1;capturePaused=false;transientFailures=0;recovery.Reset();generation++;timer.Stop();id=null;token=null;requestId=null;code.Text="—";operatorLabel.Text="";status.Text=message;start.Enabled=true;stop.Enabled=false;copy.Enabled=false;TopMost=false;}
  async Task EndSession(string message){
   if(stopping)return;stopping=true;
   string h=id,t=token,r=requestId;Reset(message);
   if(h!=null&&r!=null)try{await Post(PathFor(h,"stop"),Map("requestId",r),t);}catch{}
   stopping=false;
  }
  async Task Tick() {
   if(busy||stopping||id==null)return;busy=true;int g=generation;
   string h=id,t=token;
   try {
    phase="poll";
    var reply=await Post(PathFor(h,"poll"),Map(),t);
    if(g!=generation)return;
    var r=reply.ContainsKey("request")?reply["request"] as Dictionary<string,object>:null;
    string state=Str(r,"state"),rid=Str(r,"requestId");
    if(state=="pending"&&rid!=requestId) {
     requestId=rid;string who=Str(r,"operator")??"Unknown operator";
     var permission=Bool(r,"control")?"view your screen and control your mouse and keyboard":"view your screen only";
     operatorLabel.Text="Request from "+who;
     var screens=CurrentScreens();
     if(screens.Length<1||screens.Length>16||!NormalInputDesktop()){await EndSession("Normal Windows desktop unavailable. Reconnect manually.");return;}
     var confirm=AskLocalConsent(who,permission+" ("+screens.Length+" connected screen(s); operator may select any of these screens)");
     if(confirm&&(!NormalInputDesktop()||!SameScreens(screens,CurrentScreens())))confirm=false;
     if(g!=generation)return;
     bool accept=confirm;
     phase="decision";
     var decision=await Post(PathFor(h,"decision"),Map("requestId",rid,"accept",accept,"monitors",screens.Length),t);
     if(g!=generation)return;
     active=accept&&Str(decision,"state")=="active";control=active&&Bool(r,"control");approvedScreens=active?screens:null;
     TopMost=active;status.Text=active?"SHARING ACTIVE — use STOP SHARING at any time.":"Connection rejected.";if(!active)operatorLabel.Text="";
    } else if(state=="active"&&active&&rid==requestId) {
     int monitor=Number(r,"monitor",0),displayRevision=Number(r,"displayRevision",0);
     if(!NormalInputDesktop()){await EndSession("Windows desktop unavailable. Sharing stopped.");return;}
     var screens=CurrentScreens();
     if(!SameScreens(approvedScreens,screens)||monitor<0||monitor>=screens.Length){await EndSession("Display configuration changed. Request new consent.");return;}
     var bounds=screens[monitor].Bounds;
     phase="capture";
     string jpeg;
     try{jpeg=CaptureFrame(bounds);}
     catch(Win32Exception ex){
      // Windows can withhold pixels while RDP is minimized. No input, no stale frames, no security workaround.
      capturePaused=true;lastMonitor=-1;lastDisplayRevision=-1;
      if(!NormalInputDesktop()){await EndSession("Windows desktop unavailable. Sharing stopped.");return;}
      status.Text="Screen paused ("+FailureCode(ex)+"). Restore the RDP window to resume.";
      phase="capture pause";
      await Post(PathFor(h,"pause"),Map("requestId",rid,"monitor",monitor,"displayRevision",displayRevision),t);
      if(g==generation){transientFailures=0;recovery.Reset();}
      return;
     }
     if(!NormalInputDesktop()){await EndSession("Windows desktop unavailable. Sharing stopped.");return;}
     // Discard queued input after interruption, selection change or any failed capture.
     if(control&&!capturePaused&&transientFailures==0&&lastMonitor==monitor&&lastDisplayRevision==displayRevision&&reply.ContainsKey("events")) {
      var events=reply["events"] as IEnumerable;
      if(events!=null)foreach(object entry in events){if(!active||g!=generation||!NormalInputDesktop())break;var input=entry as Dictionary<string,object>;if(input!=null)Apply(input,bounds);}
     }
     if(active&&g==generation){
      if(!NormalInputDesktop()){await EndSession("Windows desktop unavailable. Sharing stopped.");return;}
      phase="frame upload";
      await Post(PathFor(h,"frame"),Map("requestId",rid,"jpeg",jpeg,"monitor",monitor,"displayRevision",displayRevision),t);
     }
     if(g==generation){capturePaused=false;lastMonitor=monitor;lastDisplayRevision=displayRevision;transientFailures=0;recovery.Reset();status.Text="SHARING ACTIVE — Screen "+(monitor+1)+" of "+screens.Length+". STOP SHARING at any time.";}
    } else if(active){await EndSession("Connection ended. Sharing stopped.");}
   }catch(Exception ex){
    if(g==generation){
     string reason=phase+": "+FailureCode(ex);
     if(active&&ex is GatewayFailure changed&&changed.Code=="DISPLAY_CHANGED"&&(phase=="capture pause"||phase=="frame upload")){lastMonitor=-1;lastDisplayRevision=-1;return;}
     // A brief transport interruption may recover within the original consent lease.
     // Do not retry decisions, unclassified capture failures, auth errors, or any local stop.
     if(active&&(phase=="poll"||phase=="frame upload"||phase=="capture pause")&&IsTransient(ex)&&++transientFailures<=2){
      if(!recovery.IsRunning)recovery.Start();
      if(recovery.Elapsed.TotalSeconds<8){status.Text="Connection interrupted ("+reason+"). Retrying…";return;}
     }
     await EndSession("Sharing stopped: "+reason+". Reconnect manually.");
    }
   }finally{busy=false;}
  }
  bool AskLocalConsent(string who,string permission){
   using(var dialog=new Form{Text="ABiT Remote connection request",ClientSize=new Size(430,220),FormBorderStyle=FormBorderStyle.FixedDialog,StartPosition=FormStartPosition.CenterParent,MaximizeBox=false,MinimizeBox=false,TopMost=true,Font=new Font("Segoe UI",10)}){
    var text=new Label{Text=who+" requests permission to "+permission+".\n\nAccept only if you know and trust this person. You can stop sharing at any time.",Location=new Point(18,18),Size=new Size(394,128)};
    var accept=new Button{Text="Accept",DialogResult=DialogResult.Yes,Location=new Point(205,164),Size=new Size(98,36)};
    var reject=new Button{Text="Reject",DialogResult=DialogResult.No,Location=new Point(314,164),Size=new Size(98,36)};
    dialog.Controls.AddRange(new Control[]{text,accept,reject});dialog.AcceptButton=reject;dialog.CancelButton=reject;dialog.Shown+=(s,e)=>reject.Focus();
    return dialog.ShowDialog(this)==DialogResult.Yes;
   }
  }
  string CaptureFrame(Rectangle bounds){
   using(var bmp=new Bitmap(bounds.Width,bounds.Height,PixelFormat.Format24bppRgb)){
    using(var gr=Graphics.FromImage(bmp))gr.CopyFromScreen(bounds.Location,Point.Empty,bounds.Size);
    int w=Math.Min(1280,bmp.Width),h=(int)((long)bmp.Height*w/bmp.Width);if(h>1200){w=(int)((long)w*1200/h);h=1200;}
    using(var resized=new Bitmap(bmp,new Size(Math.Max(1,w),Math.Max(1,h))))using(var mem=new MemoryStream()){
     var encoder=ImageCodecInfo.GetImageEncoders().First(e=>e.MimeType=="image/jpeg");
     using(var options=new EncoderParameters(1)){options.Param[0]=new EncoderParameter(System.Drawing.Imaging.Encoder.Quality,55L);resized.Save(mem,encoder,options);}
     return Convert.ToBase64String(mem.ToArray());
    }
   }
  }
  // Explicitly attended input only. No elevation, hooks, hidden agent, command execution or persistence.
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  bool FocusOnMonitor(Rectangle bounds){var window=GetForegroundWindow();return window!=IntPtr.Zero&&!ContainsFocus&&Screen.FromHandle(window).Bounds==bounds;}
  [DllImport("user32.dll")] static extern void mouse_event(uint flags,uint dx,uint dy,uint data,UIntPtr extra);
  [StructLayout(LayoutKind.Sequential)] struct INPUT {public uint type;public UNION u;}
  [StructLayout(LayoutKind.Explicit)] struct UNION {[FieldOffset(0)]public MOUSEINPUT mouse;[FieldOffset(0)]public KEYBDINPUT key;}
  [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT {public int dx,dy;public uint data,flags,time;public UIntPtr extra;}
  [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT {public ushort vk,scan;public uint flags,time;public UIntPtr extra;}
  [DllImport("user32.dll",SetLastError=true)] static extern uint SendInput(uint count,INPUT[] inputs,int size);
  static void Key(ushort vk,ushort scan,uint flags){var down=new INPUT{type=1,u=new UNION{key=new KEYBDINPUT{vk=vk,scan=scan,flags=flags}}};var up=down;up.u.key.flags|=2;SendInput(2,new[]{down,up},Marshal.SizeOf(typeof(INPUT)));}
  static readonly Dictionary<string,ushort> Keys=new Dictionary<string,ushort>{{"Enter",13},{"Tab",9},{"Escape",27},{"Backspace",8},{"Delete",46},{"ArrowUp",38},{"ArrowDown",40},{"ArrowLeft",37},{"ArrowRight",39},{"Home",36},{"End",35},{"PageUp",33},{"PageDown",34}};
  void Apply(Dictionary<string,object> input,Rectangle b){
   if(!active||!control)return;
   string kind=Str(input,"kind");
   if(kind=="click"){
    double x=Convert.ToDouble(input["x"]),y=Convert.ToDouble(input["y"]);if(double.IsNaN(x)||double.IsNaN(y)||x<0||x>=1||y<0||y>=1)return;
    string button=Str(input,"button");if(button!="left"&&button!="right")return;
    var target=new Point(b.Left+(int)(x*b.Width),b.Top+(int)(y*b.Height));
    // The operator cannot click the local control window, which remains available to the client.
    if(Bounds.Contains(target)&&Visible)return;
    Cursor.Position=target;mouse_event(button=="left"?2u:8u,0,0,0,UIntPtr.Zero);mouse_event(button=="left"?4u:16u,0,0,0,UIntPtr.Zero);
   }else if(kind=="key"){
    ushort key;if(Keys.TryGetValue(Str(input,"key")??"",out key)&&FocusOnMonitor(b))Key(key,0,(key>=33&&key<=40)||key==46?1u:0u);
   }else if(kind=="text"&&FocusOnMonitor(b)){
    string value=Str(input,"text");if(value==null||value.Length>32||value.Any(Char.IsControl))return;foreach(char ch in value)Key(0,ch,4);
   }
  }
 }
}
