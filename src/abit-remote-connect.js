(() => {
  'use strict';
  const command=document.getElementById('installCommand');
  const button=document.getElementById('copyCommand');
  const status=document.getElementById('copyStatus');
  button?.addEventListener('click',async()=>{
    try{
      await navigator.clipboard.writeText(command.value);
      status.textContent='Command copied.';
    }catch{
      command.focus();
      command.select();
      status.textContent='Select and copy the command.';
    }
  });
})();
