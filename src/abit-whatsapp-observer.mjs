// Synthetic DOM contract for the selected-tab experiment. No WhatsApp selectors or clicks.
export function observeFixture(root, binding, emit) {
  const document = root.ownerDocument;
  if (document.URL !== 'about:blank' || root.dataset.fixture !== 'whatsapp-simulation')
    throw new Error('Only an offline fixture can be observed');
  const {account,tab,generation,chats,senders} = structuredClone(binding);
  const observer = new MutationObserver(scan);
  let stopped = false;
  function stop() {
    stopped = true;
    observer.disconnect();
  }
  function scan() {
    if (stopped) return;
    if (!root.isConnected || root.dataset.account !== account || root.dataset.tab !== tab ||
        root.dataset.generation !== generation || document.URL !== 'about:blank') return stop();
    if (root.dataset.typing === 'true') return;
    for (const thread of root.querySelectorAll('[data-chat]')) {
      const chat = thread.dataset.chat;
      if (!chats.includes(chat) || !['open','unread'].includes(thread.dataset.state)) continue;
      for (const item of thread.querySelectorAll(':scope > [data-message]')) {
        const {message,sender,direction} = item.dataset;
        if (!message || !senders.includes(sender) || direction !== 'incoming') continue;
        emit({account,tab,generation,chat,message,sender,text:item.textContent,outgoing:false});
      }
    }
  }
  observer.observe(root,{subtree:true,childList:true,attributes:true,characterData:true});
  scan();
  return stop;
}
