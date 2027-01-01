import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';

const id = z.string().regex(/^[a-zA-Z0-9_-]{1,80}$/);
const binding = z.object({
  owner: z.string().min(1), device: z.string().min(1), account: id, tab: id,
  generation: id, chats: z.array(id).min(1).max(100), senders: z.array(id).max(100)
}).strict();
const event = z.object({
  account: id, tab: id, generation: id, chat: id, sender: id, message: id,
  text: z.string().trim().min(1).max(65536), outgoing: z.boolean()
}).strict();

// Local simulation only. No credentials, DOM writes, network clients or outbound transports.
export class SimulationInbox {
  #db;
  #binding;
  #scope;
  #paused = false;
  constructor(config, file = ':memory:') {
    const b = this.#binding = binding.parse(config);
    this.#scope = JSON.stringify([b.owner,b.device,b.account]);
    this.#db = new DatabaseSync(file);
    this.#db.exec(`CREATE TABLE IF NOT EXISTS wa_events(
      seq INTEGER PRIMARY KEY, scope TEXT NOT NULL, chat TEXT NOT NULL,
      message TEXT NOT NULL, sender TEXT NOT NULL, body TEXT NOT NULL,
      UNIQUE(scope, chat, message))`);
  }
  close() { this.#db.close(); }
  matches(owner,device) {
    return owner === this.#binding.owner && device === this.#binding.device;
  }
  pause() { this.#paused = true; }
  receive(input) {
    if (this.#paused) return 'paused';
    const parsed = event.safeParse(input);
    if (!parsed.success) return 'invalid';
    const e = parsed.data, b = this.#binding;
    if (e.account !== b.account || e.tab !== b.tab || e.generation !== b.generation ||
        !b.chats.includes(e.chat) || !b.senders.includes(e.sender)) return 'denied';
    if (e.outgoing) return 'ignored';
    const result = this.#db.prepare(`INSERT INTO wa_events(scope,chat,message,sender,body)
      VALUES(?,?,?,?,?) ON CONFLICT(scope,chat,message) DO NOTHING`)
      .run(this.#scope,e.chat,e.message,e.sender,e.text);
    if (result.changes) return 'recorded';
    const original = this.#db.prepare('SELECT sender,body FROM wa_events WHERE scope=? AND chat=? AND message=?')
      .get(this.#scope,e.chat,e.message);
    return original.sender === e.sender && original.body === e.text ? 'duplicate' : 'conflict';
  }
  receiveBatch(events) {
    const recorded=[];
    this.#db.exec('BEGIN');
    try {
      for(const event of events){
        const result=this.receive(event);
        if(result==='recorded'){
          const {seq}=this.#db.prepare('SELECT last_insert_rowid() AS seq').get();
          recorded.push(seq);
        }else if(result!=='duplicate')throw Error('Invalid batch');
      }
      this.#db.exec('COMMIT');
      return recorded;
    }catch(error){this.#db.exec('ROLLBACK');throw error;}
  }
  latest(){
    const params=[this.#scope,JSON.stringify(this.#binding.chats),JSON.stringify(this.#binding.senders)];
    const filter=' FROM wa_events WHERE scope=? AND chat IN (SELECT value FROM json_each(?)) AND sender IN (SELECT value FROM json_each(?))';
    const {total}=this.#db.prepare('SELECT count(*) AS total'+filter).get(...params);
    const items=this.#db.prepare('SELECT seq,chat,body'+filter+' ORDER BY seq DESC LIMIT 30').all(...params).reverse();
    return {total,items};
  }
  list() {
    return this.#binding.chats.map(chat => ({chat,count:this.read(chat).total}));
  }
  read(chat, after=0, limit=25) {
    if (!this.#binding.chats.includes(chat)) throw new Error('Chat unavailable');
    z.number().int().nonnegative().safe().parse(after);
    z.number().int().min(1).max(50).parse(limit);
    const allowed = this.#binding.senders;
    const filter = ' FROM wa_events WHERE scope=? AND chat=? AND sender IN (SELECT value FROM json_each(?))';
    const params = [this.#scope,chat,JSON.stringify(allowed)];
    const {total} = this.#db.prepare('SELECT count(*) AS total'+filter).get(...params);
    const items = this.#db.prepare('SELECT seq,message,sender,body'+filter+' AND seq>? ORDER BY seq LIMIT ?')
      .all(...params,after,limit);
    return {simulation:true,paused:this.#paused,total,items};
  }
}
