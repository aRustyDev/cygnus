// Synthetic data only. Deploy to a disposable namespace without production bindings.
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
interface Env {OBJ: DurableObjectNamespace<Probe>}
export class Probe extends DurableObject<Env> {
 async state(){const rows=await this.ctx.storage.list(); return {keys:rows.size, alarm:await this.ctx.storage.getAlarm()};}
 async start(){this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS sample (id INTEGER PRIMARY KEY)');this.ctx.storage.sql.exec('INSERT OR IGNORE INTO sample VALUES (1)');return this.state();}
 async put(){await this.ctx.storage.put('synthetic-key','synthetic-value');return this.state();}
 async set(){await this.ctx.storage.setAlarm(Date.now()+86400000);return this.state();}
 async clear(){await this.ctx.storage.delete('synthetic-key');await this.ctx.storage.deleteAlarm();return this.state();}
 async alarm(){}
}
export class Drill extends WorkerEntrypoint<Env> {
 id(){return this.env.OBJ.idFromName('sample').toString();}
 run(phase:string){const o=this.env.OBJ.getByName('sample');if(phase==='start')return o.start();if(phase==='put')return o.put();if(phase==='set')return o.set();if(phase==='clear')return o.clear();if(phase==='state')return o.state();throw Error('invalid phase');}
}
export default {fetch(){return new Response(null,{status:404})}};
