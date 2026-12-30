(() => {
  'use strict';
  for (const [inputId,buttonId,statusId] of [['installCommand','copyCommand','copyStatus'],['linuxInstallCommand','linuxCopyCommand','linuxCopyStatus']]) {
  const command=document.getElementById(inputId);
  const button=document.getElementById(buttonId);
  const status=document.getElementById(statusId);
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
  }
})();
