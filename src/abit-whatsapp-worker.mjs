import { z } from 'zod';

const intent = z.discriminatedUnion('kind', [
  z.object({kind:z.literal('ignore')}).strict(),
  z.object({kind:z.literal('escalate')}).strict(),
  z.object({kind:z.literal('draft'),text:z.string().trim().min(1).max(800)}).strict(),
  z.object({kind:z.literal('task'),reference:z.string().regex(/^QA-[0-9]{1,8}$/)}).strict()
]);

// Accept structured mock decisions, never instructions or functions from a message.
export class SimulationWorker {
  #inbox;
  #enabledChats;
  #decisions = new Map();
  #tasks = new Map();
  constructor(inbox, taskChats = []) {
    this.#inbox = inbox;
    this.#enabledChats = new Set(taskChats);
  }
  review(chat,seq,proposal) {
    z.number().int().positive().safe().parse(seq);
    const {paused,items:[message]} = this.#inbox.read(chat,seq-1,1);
    if (paused || message?.seq !== seq) return {simulation:true,state:'blocked'};
    if (this.#decisions.has(seq)) return this.#decisions.get(seq);
    const parsed = intent.safeParse(proposal);
    const choice = parsed.success ? parsed.data : {kind:'escalate'};
    let result = {state:'review'};
    if (choice.kind === 'ignore') result = {state:'ignored'};
    if (choice.kind === 'draft') result = {state:'draft',text:choice.text};
    if (choice.kind === 'task' && this.#enabledChats.has(chat)) {
      const key = JSON.stringify([chat,choice.reference]);
      if (!this.#tasks.has(key)) this.#tasks.set(key,'SIM-'+(this.#tasks.size+1));
      result = {state:'mock_task',task:this.#tasks.get(key)};
    }
    const record = Object.freeze({simulation:true,chat,seq,...result});
    this.#decisions.set(seq,record);
    return record;
  }
}
