import test from 'node:test';
import assert from 'node:assert/strict';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { createDeviceMcp } from '../src/abit-remote-mcp.mjs';
import { SimulationInbox } from '../src/abit-whatsapp-store.mjs';
import { WhatsAppSimulationBridge } from '../src/abit-whatsapp-bridge.mjs';

test('MCP defaults off, rechecks identity and device per read and exposes no send tool', async t=>{
  const device='node/test/qa', ctx={userId:'qa'};
  const inbox=new SimulationInbox({owner:'qa',device,account:'qa',tab:'t',generation:'g',chats:['a'],senders:['u']});
  t.after(()=>inbox.close());
  inbox.receive({account:'qa',tab:'t',generation:'g',chat:'a',message:'m',sender:'u',text:'fixture only',outgoing:false});
  let permitted=true, identity=true;
  const service={permittedDevice(_,d,fn){
    if(!permitted || d!==device) throw new Error('Denied');
    return fn();
  }};
  async function connect(whatsappBridge){
    const server=createDeviceMcp({ctx,service,jobs:{},publicUrl:'https://example.invalid',whatsappBridge,
      requireWorkIdentity(){if(!identity)throw new Error('Denied');}});
    const client=new Client({name:'test',version:'1.0.0'});
    const [a,b]=InMemoryTransport.createLinkedPair();
    await server.connect(a);
    await client.connect(b);
    t.after(async()=>{await client.close();await server.close();});
    return client;
  }
  const tools=async client=>(await client.listTools()).tools.map(t=>t.name).filter(n=>n.startsWith('whatsapp_')).sort();
  assert.deepEqual(await tools(await connect()),[]);
  const client=await connect(new WhatsAppSimulationBridge(service,inbox));
  assert.deepEqual(await tools(client),['whatsapp_list_chats','whatsapp_read_messages']);
  const read=(chat_id='a')=>client.callTool({name:'whatsapp_read_messages',arguments:{device_id:device,chat_id}});
  const list=await client.callTool({name:'whatsapp_list_chats',arguments:{device_id:device}});
  assert.deepEqual(JSON.parse(list.content[0].text).chats,[{chat:'a',count:1}]);
  assert.equal(JSON.parse((await read()).content[0].text).items[0].body,'fixture only');
  assert.ok((await read('private')).isError);
  ctx.userId='other';
  assert.ok((await read()).isError);
  ctx.userId='qa';permitted=false;
  assert.ok((await read()).isError);
  permitted=true;identity=false;
  assert.ok((await read()).isError);
});
