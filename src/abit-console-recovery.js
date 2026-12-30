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
    async function useHttps(me, current) {
      let id, stopped = false, sending = false, seq = 0;
      const queue = [];
      async function post(op, data = {}) {
        const response = await fetch('/api/console/control', {
          method:'POST', cache:'no-store', redirect:'error', signal:AbortSignal.timeout(25000),
          headers:{'Content-Type':'application/json','X-Abit-Session':me.sessionId,'X-CSRF-Token':me.csrf},
          body:JSON.stringify({op,id,...data}), keepalive:op==='close'
        });
        if (!response.ok) throw new Error('Console connection unavailable');
        return response.status===204 ? null : response.json();
      }
      function close() {
        if (stopped) return;
        stopped = true;
        window.removeEventListener('pagehide',close);
        clearInterval(control.pingTimer);
        queue.length = 0;
        if (id) post('close').catch(()=>{});
      }
      function fail() {
        if (current===generation && !stopped) control.Stop(1006);
        else close();
      }
      async function flush() {
        if (sending || stopped) return;
        sending = true;
        try {
          while (queue.length && !stopped) {
            await post('send',{seq:seq++,frames:queue.splice(0,64)});
          }
        } catch { fail(); }
        finally { sending = false; }
      }
      try {
        id = (await post('open')).id;
        if (current!==generation) return close();
        control.socket = {close,send(frame) {
          if (stopped) return;
          if (queue.length>=256) return fail();
          queue.push(frame);
          queueMicrotask(flush);
        }};
        window.addEventListener('pagehide',close,{once:true});
        control.connectstate = 1;
        control.pingTimer = setInterval(()=>control.send({action:'ping'}),29000);
        while (!stopped && current===generation) {
          const {frames} = await post('read');
          for (const data of frames) {
            if (stopped || current!==generation) return;
            control.xxOnMessage({data});
          }
        }
      } catch { fail(); }
    }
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
        if (!accepted) return original.call(socket,event);
        if (exhausted) return useHttps(me,current);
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
