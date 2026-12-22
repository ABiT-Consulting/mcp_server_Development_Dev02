"""Apply a narrow Windows-only KVM identity guard to the pinned upstream source.
Build and review on a dedicated candidate run; never install this binary here.
"""
import pathlib
import subprocess
import sys

COMMIT = "97bb7b9597bab06d69b1e024fb98babcb2755b1a"
root = pathlib.Path(sys.argv[1]).resolve()
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip() == COMMIT
assert not subprocess.check_output(["git","-C",str(root),"status","--porcelain"],text=True).strip()

def edit(filename, replacements):
    p = root / filename
    s = p.read_text(encoding="utf-8")
    for old,new in replacements:
        if s.count(old) != 1:
            raise RuntimeError(f"Expected one exact anchor in {filename}: {old[:100]!r}")
        s = s.replace(old,new,1)
    p.write_text(s,encoding="utf-8",newline="\n")

edit("meshcore/KVM/Windows/kvm.h", [
    ("void kvm_pause(int pause);","int kvm_relay_session_verified(int tsid, void *reserved);\nvoid kvm_pause(int pause);"),
])
edit("meshcore/KVM/Windows/kvm.c", [
    ("static ILibProcessPipe_Process gChildProcess;",
     """static ILibProcessPipe_Process gChildProcess;
/* The service has exactly one native KVM relay. Bind it to the owning stream
 * and an explicit terminal session, including when the helper respawns. */
static void *gKvmOwner = NULL;
static int gKvmServiceMode = 0;
int kvm_relay_session_verified(int tsid, void *reserved)
{
    DWORD actual = 0xFFFFFFFF, pid;
    if (reserved == NULL || reserved != gKvmOwner || tsid <= 0 ||
        tsid != gProcessTSID || g_shutdown != 0) { return 0; }
    if (gKvmServiceMode)
    {
        if (gChildProcess == NULL) { return 0; }
        pid = ILibProcessPipe_Process_GetPID(gChildProcess);
    }
    else { pid = GetCurrentProcessId(); }
    return pid != 0 && ProcessIdToSessionId(pid, &actual) &&
        actual == (DWORD)tsid;
}"""),
    ("""int kvm_relay_feeddata(char *buf, int len, ILibKVM_WriteHandler writeHandler, void *reserved)
{
	if (gChildProcess != NULL)""",
     """int kvm_relay_feeddata(char *buf, int len, ILibKVM_WriteHandler writeHandler, void *reserved)
{
    /* Never fall back to local input while a service child is absent or unverified. */
    if (buf == NULL || len < 4 || !kvm_relay_session_verified(gProcessTSID, reserved)) { return 0; }
	if (gChildProcess != NULL)"""),
    ("""			HANDLE ht = CreateThread(NULL, 0, kvm_ctrlaltdel, 0, 0, 0);""",
     """			/* The service SAS API targets the physical console. Do not redirect it
             * from an RDP viewer into an unrelated Windows session. */
            if ((DWORD)gProcessTSID != WTSGetActiveConsoleSessionId()) { return len; }
			HANDLE ht = CreateThread(NULL, 0, kvm_ctrlaltdel, 0, 0, 0);"""),
    ("""	UNREFERENCED_PARAMETER(exitCode);
	UNREFERENCED_PARAMETER(sender);

	if (g_restartcount < 4 && g_shutdown == 0)
	{
		kvm_relay_restart(1, pipeMgr, exePath, writeHandler, reserved);
	}
	else""",
     """	UNREFERENCED_PARAMETER(exitCode);
    /* An old child can exit after a new stream is opened. It cannot restart it. */
    if (sender != gChildProcess || reserved != gKvmOwner) { return; }
    gChildProcess = NULL;
	if (g_restartcount < 4 && g_shutdown == 0)
	{
        ++g_restartcount;
		if (!kvm_relay_restart(1, pipeMgr, exePath, writeHandler, reserved))
        { g_shutdown = 1; writeHandler(NULL, 0, reserved); }
	}
	else"""),
    ("""	unsigned short size = 0;
	UNREFERENCED_PARAMETER(sender);
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void **)user)[0];
	void *reserved = ((void **)user)[1];

	if (bufferLen > 4)""",
     """	unsigned short size = 0;
	ILibKVM_WriteHandler writeHandler = (ILibKVM_WriteHandler)((void **)user)[0];
	void *reserved = ((void **)user)[1];

    /* Check the actual child process session before delivering any KVM packet. */
    if (sender != gChildProcess || !kvm_relay_session_verified(gProcessTSID, reserved))
    {
        *bytesConsumed = bufferLen;
        return;
    }

	if (bufferLen > 4)"""),
    ("""	void **user = (void **)ILibMemory_Allocate(4 * sizeof(void *), 0, NULL, NULL);

	if (parms0[1] == NULL)""",
     """    DWORD childSession = 0xFFFFFFFF;
	void **user;
    if (reserved == NULL || reserved != gKvmOwner || !gKvmServiceMode ||
        gProcessTSID <= 0 || gChildProcess != NULL) { return 0; }
    user = (void **)ILibMemory_Allocate(4 * sizeof(void *), 0, NULL, NULL);

	if (parms0[1] == NULL)"""),
    ("""	g_slavekvm = ILibProcessPipe_Process_GetPID(gChildProcess);
	char tmp[255];""",
     """    if (gChildProcess == NULL)
    {
        ILibMemory_Free(user);
        g_shutdown = 1;
        return 0;
    }
	g_slavekvm = ILibProcessPipe_Process_GetPID(gChildProcess);
    if (g_slavekvm <= 0 || !ProcessIdToSessionId((DWORD)g_slavekvm, &childSession) ||
        childSession != (DWORD)gProcessTSID)
    {
        ILibProcessPipe_Process rejected = gChildProcess;
        gChildProcess = NULL;
        g_shutdown = 1;
        ILibProcessPipe_Process_SoftKill(rejected);
        ILibMemory_Free(user);
        return 0;
    }
	char tmp[255];"""),
    ("""int kvm_relay_setup(char *exePath, void *processPipeMgr, ILibKVM_WriteHandler writeHandler, void *reserved, int tsid)
{
	if (processPipeMgr != NULL)""",
     """int kvm_relay_setup(char *exePath, void *processPipeMgr, ILibKVM_WriteHandler writeHandler, void *reserved, int tsid)
{
    DWORD actual = 0xFFFFFFFF;
    if (reserved == NULL || tsid <= 0 || gKvmOwner != NULL ||
        gChildProcess != NULL || ThreadRunning == 1) { return 0; }
    if (processPipeMgr == NULL &&
        (!ProcessIdToSessionId(GetCurrentProcessId(), &actual) || actual != (DWORD)tsid))
    { return 0; }
    gKvmOwner = reserved;
    gKvmServiceMode = (processPipeMgr != NULL);
    gProcessTSID = tsid;
	if (processPipeMgr != NULL)"""),
    ("""		return kvm_relay_restart(1, processPipeMgr, exePath, writeHandler, reserved);
#else
		return (0);""",
     """        if (kvm_relay_restart(1, processPipeMgr, exePath, writeHandler, reserved)) { return 1; }
        gKvmOwner = NULL;
        return 0;
#else
        gKvmOwner = NULL;
		return (0);"""),
    ("""		kvmthread = CreateThread(NULL, 0, kvm_server_mainloop, (void *)parms, 0, 0);
		if (kvmthread != 0)
		{
			CloseHandle(kvmthread);
		}
		return 1;""",
     """        g_shutdown = 0;
		kvmthread = CreateThread(NULL, 0, kvm_server_mainloop, (void *)parms, 0, 0);
		if (kvmthread != 0)
		{
			CloseHandle(kvmthread);
            return 1;
		}
        g_shutdown = 1;
        gKvmOwner = NULL;
        ILibMemory_Free(parms);
		return 0;"""),
    ("""	g_shutdown = 1;
	if (gChildProcess != NULL)
	{
		ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM.c/kvm_cleanup: Attempting to kill child process");
		ILibProcessPipe_Process_SoftKill(gChildProcess);
		gChildProcess = NULL;""",
     """	g_shutdown = 1;
    gKvmOwner = NULL;
	if (gChildProcess != NULL)
	{
        ILibProcessPipe_Process previous = gChildProcess;
        gChildProcess = NULL;
		ILibRemoteLogging_printf(ILibChainGetLogger(gILibChain), ILibRemoteLogging_Modules_Agent_KVM, ILibRemoteLogging_Flags_VerbosityLevel_1, "KVM.c/kvm_cleanup: Attempting to kill child process");
		ILibProcessPipe_Process_SoftKill(previous);""")
])
edit("meshcore/agentcore.c", [
    ("""	ILibDuktape_DuplexStream *stream;
}RemoteDesktop_Ptrs;""",
     """	ILibDuktape_DuplexStream *stream;
#ifdef WIN32
    int windowsSessionId;
    unsigned long windowsGeneration;
#endif
}RemoteDesktop_Ptrs;
#if defined(WIN32) && defined(_LINKVM)
static unsigned long windowsKvmGeneration = 0;
#endif"""),
    ("""	RemoteDesktop_Ptrs *ptrs;
	size_t bufferLen;
} RemoteDesktop_KVM_WriteState;""",
     """	RemoteDesktop_Ptrs *ptrs;
	size_t bufferLen;
    unsigned long generation;
} RemoteDesktop_KVM_WriteState;"""),
    ("""	ILibDuktape_DuplexStream_WriteData(state->ptrs->stream, (char*)user, state->bufferLen);
	ILibMemory_Free(user);""",
     """    if (ILibMemory_CanaryOK(state->ptrs) && state->ptrs->stream != NULL &&
        state->ptrs->windowsGeneration == state->generation &&
        kvm_relay_session_verified(state->ptrs->windowsSessionId, state->ptrs))
    { ILibDuktape_DuplexStream_WriteData(state->ptrs->stream, (char*)user, state->bufferLen); }
	ILibMemory_Free(user);"""),
    ("""#ifdef WIN32
	if (duk_ctx_is_alive(ptrs->ctx))""",
     """#ifdef WIN32
    if (!kvm_relay_session_verified(ptrs->windowsSessionId, ptrs))
    { return ILibTransport_DoneState_ERROR; }
	if (duk_ctx_is_alive(ptrs->ctx))"""),
    ("""			state->ptrs = ptrs;
			// Allocation sizes""",
     """			state->ptrs = ptrs;
            state->generation = ptrs->windowsGeneration;
			// Allocation sizes"""),
    ("""#ifdef WIN32
	kvm_relay_feeddata(buffer, bufferLen, ILibDuktape_MeshAgent_RemoteDesktop_KVM_WriteSink, user);""",
     """#ifdef WIN32
    RemoteDesktop_Ptrs *binding = (RemoteDesktop_Ptrs*)user;
    if (!ILibMemory_CanaryOK(binding) || !kvm_relay_session_verified(binding->windowsSessionId, binding))
    { return ILibTransport_DoneState_ERROR; }
	kvm_relay_feeddata(buffer, bufferLen, ILibDuktape_MeshAgent_RemoteDesktop_KVM_WriteSink, user);"""),
    ("""	int TSID = duk_is_number(ctx, 0) ? duk_require_int(ctx, 0) : -1;
#endif

#if !defined(WIN32) && !defined(__APPLE__)""",
     """	int TSID = duk_is_number(ctx, 0) ? duk_require_int(ctx, 0) : -1;
#endif
#ifdef WIN32
    /* Resolve the default console once. Never silently retarget a live stream. */
    if (TSID == -1) { TSID = (int)WTSGetActiveConsoleSessionId(); }
    if (TSID <= 0) { return duk_error(ctx, DUK_ERR_ERROR, "KVM Windows session unavailable"); }
#endif

#if !defined(WIN32) && !defined(__APPLE__)"""),
    ("""		ptrs = (RemoteDesktop_Ptrs*)Duktape_GetBuffer(ctx, -1, NULL);
		duk_pop(ctx);
		return 1;
	}""",
     """		ptrs = (RemoteDesktop_Ptrs*)Duktape_GetBuffer(ctx, -1, NULL);
#ifdef WIN32
        if (ptrs == NULL || ptrs->windowsSessionId != TSID ||
            !kvm_relay_session_verified(TSID, ptrs))
        { return duk_error(ctx, DUK_ERR_ERROR, "KVM Windows session conflict or unverified binding"); }
#endif
		duk_pop(ctx);
		return 1;
	}"""),
    ("""	memset(ptrs, 0, sizeof(RemoteDesktop_Ptrs));
	ptrs->MeshAgentObject = duk_get_heapptr(ctx, -2);""",
     """	memset(ptrs, 0, sizeof(RemoteDesktop_Ptrs));
#ifdef WIN32
    ptrs->windowsSessionId = TSID;
    ptrs->windowsGeneration = ++windowsKvmGeneration;
#endif
	ptrs->MeshAgentObject = duk_get_heapptr(ctx, -2);"""),
    ("""#ifdef WIN32
	#ifdef _WINSERVICE
		kvm_relay_setup(agent->exePath, agent->runningAsConsole ? NULL : agent->pipeManager, ILibDuktape_MeshAgent_RemoteDesktop_KVM_WriteSink, ptrs, TSID);
	#else
		kvm_relay_setup(agent->exePath, NULL, ILibDuktape_MeshAgent_RemoteDesktop_KVM_WriteSink, ptrs, TSID);
	#endif	
#else""",
     """#ifdef WIN32
	#ifdef _WINSERVICE
        int bound = kvm_relay_setup(agent->exePath, agent->runningAsConsole ? NULL : agent->pipeManager, ILibDuktape_MeshAgent_RemoteDesktop_KVM_WriteSink, ptrs, TSID);
	#else
        int bound = kvm_relay_setup(agent->exePath, NULL, ILibDuktape_MeshAgent_RemoteDesktop_KVM_WriteSink, ptrs, TSID);
	#endif
        if (!bound)
        {
            /* Do not let the failed stream finalizer clean up a different owner. */
            ptrs->ctx = NULL;
            ptrs->stream = NULL;
            duk_push_this(ctx);
            duk_del_prop_string(ctx, -1, REMOTE_DESKTOP_STREAM);
            duk_pop(ctx);
            return duk_error(ctx, DUK_ERR_ERROR, "KVM Windows session binding failed");
        }
#else""")
])
subprocess.run(["git","-C",str(root),"diff","--check"],check=True)
print("Patched pinned Windows KVM source; no installation or deployment performed.")
