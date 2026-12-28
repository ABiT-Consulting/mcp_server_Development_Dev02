// Extend only the native console's initial control handshake. Never replay messages.
;(function () {
  const create = window.MeshServerCreateControl;
  if (typeof create !== 'function') return;
  window.MeshServerCreateControl = function (domain, cookie) {
    const control = create(domain, cookie);
    if (domain !== '/console/' || cookie) return control;
    const start = control.Start, stop = control.Stop;
    let timer, generation = 0, attempt = 0, identity;
    const delays = [750, 2250];
    const readIdentity = () => fetch('/api/me', {
      cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(5000)
    }).then(r => r.ok ? r.json() : null).catch(() => null);
    function report(me, stage) {
      if (!me?.sessionId || !me.csrf) return;
      return fetch('/api/console/handshake', {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(4000),
        headers: {'Content-Type':'application/json','X-Abit-Session':me.sessionId,'X-CSRF-Token':me.csrf},
        body: JSON.stringify({stage, attempt})
      }).then(r => r.ok).catch(() => false);
    }
    control.Stop = function (code) {
      generation++;
      clearTimeout(timer);
      stop(code);
    };
    function connect() {
      const current = ++generation;
      start();
      const socket = control.socket;
      if (!socket) return;
      const original = socket.onclose;
      socket.onclose = async function (event) {
        if (current !== generation || control.socket !== socket) return;
        if (control.State !== 1 || event.code !== 1006) return original.call(socket,event);
        control.connectstate = 0;
        clearInterval(control.pingTimer);
        control.pingTimer = null;
        const me = await identity;
        if (current !== generation) return;
        const exhausted = attempt >= delays.length;
        const accepted = await report(me,exhausted ? 'exhausted' : 'initial-close');
        if (current !== generation) return;
        if (!accepted || exhausted) return original.call(socket,event);
        timer = setTimeout(async () => {
          if (current !== generation) return;
          const fresh = await readIdentity();
          if (current !== generation) return;
          if (!fresh || fresh.sessionId !== me.sessionId || fresh.userId !== me.userId)
            return original.call(socket,event);
          attempt++;
          connect();
        },delays[attempt]);
      };
    }
    control.Start = function () {
      if (control.State !== 0) return;
      attempt = 0;
      identity = readIdentity();
      connect();
    };
    return control;
  };
})();
