import { WorkerEntrypoint } from 'cloudflare:workers';

interface Env { MIGRATION_ARCHIVE: R2Bucket; HISTORY_ARCHIVE: R2Bucket; TARGET_NAMESPACE: string; MIGRATION_ID: string }
type ArchivePage = { objects: Array<{key:string}>; truncated: boolean; cursor?:string };
const encoder = new TextEncoder();
function prefix(env:Env, kind:'migration'|'history'):string {
  if (!env || !/^sha256:[0-9a-f]{64}$/.test(env.TARGET_NAMESPACE) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(env.MIGRATION_ID)) throw new Error('archive reader unavailable');
  return `${kind==='migration'?'scheduler-history-v2':'v2-history-authority'}/${env.TARGET_NAMESPACE}/${env.MIGRATION_ID}/`;
}
async function read(env:Env,kind:'migration'|'history',key:string):Promise<{size:number;body:string}|null> {
  const root=prefix(env,kind), suffix=typeof key==='string'&&key.startsWith(root)?key.slice(root.length):'';
  if (!(kind==='migration' ? /^[1-9][0-9]{0,15}\.json$/.test(suffix) : /^[0-9]{16}\.json$/.test(suffix))) throw new Error('archive key outside scope');
  const object=await (kind==='migration'?env.MIGRATION_ARCHIVE:env.HISTORY_ARCHIVE).get(key),max=kind==='migration'?8*1024*1024:512*1024+4096;
  if(!object) return null;
  if(!Number.isSafeInteger(object.size) || object.size<1 || object.size>max) throw new Error('archive object invalid');
  const body=await object.text();if(encoder.encode(body).byteLength!==object.size) throw new Error('archive object differs');
  return {size:object.size,body};
}
async function list(env:Env,kind:'migration'|'history',input:{prefix:string;limit:number;cursor?:string}):Promise<ArchivePage> {
  const root=prefix(env,kind);
  if(!input || input.prefix!==root || !Number.isSafeInteger(input.limit) || input.limit<1 || input.limit>41 || (input.cursor!==undefined && (typeof input.cursor!=='string' || !input.cursor || input.cursor.length>2048))) throw new Error('archive inventory outside scope');
  const result=await (kind==='migration'?env.MIGRATION_ARCHIVE:env.HISTORY_ARCHIVE).list({prefix:root,limit:input.limit,...(input.cursor===undefined?{}:{cursor:input.cursor})});
  if(!result || typeof result.truncated!=='boolean' || !Array.isArray(result.objects) || result.objects.length>input.limit || result.objects.some(x=>typeof x.key!=='string' || !x.key.startsWith(root))) throw new Error('archive inventory invalid');
  if(result.truncated && (typeof result.cursor!=='string' || !result.cursor || result.cursor.length>2048)) throw new Error('archive inventory cursor invalid');
  return {objects:result.objects.map(x=>({key:x.key})),truncated:result.truncated,...(result.truncated?{cursor:result.cursor}: {})};
}
/** Bounded read-only batch; callers must independently authenticate contents. */
async function batch(env:Env,kind:'migration'|'history',input:{keys:string[]}):Promise<{objects:Array<{key:string;size:number;body:string}>;inventory:ArchivePage}> {
  if(!input || !Array.isArray(input.keys) || input.keys.length<1 || input.keys.length>40 || new Set(input.keys).size!==input.keys.length)throw new Error('archive batch invalid');
  const keys=structuredClone(input.keys),inventory=await list(env,kind,{prefix:prefix(env,kind),limit:keys.length+1});
  let bytes=0;const objects:Array<{key:string;size:number;body:string}>=[],root=prefix(env,kind),bucket=kind==='migration'?env.MIGRATION_ARCHIVE:env.HISTORY_ARCHIVE;
  for(const key of keys){const suffix=typeof key==='string'&&key.startsWith(root)?key.slice(root.length):'';if(!(kind==='migration'?/^[1-9][0-9]{0,15}\.json$/.test(suffix):/^[0-9]{16}\.json$/.test(suffix)))throw new Error('archive batch outside scope');const value=await bucket.get(key);if(!value || !Number.isSafeInteger(value.size) || value.size<1 || (bytes+=value.size)>4*1024*1024 || (kind==='history'&&value.size>512*1024+4096))throw new Error('archive batch unavailable or exceeds bound');const body=await value.text();if(encoder.encode(body).length!==value.size)throw new Error('archive batch object differs');objects.push({key,size:value.size,body});}
  return {objects,inventory};
}
/** Read-only private RPC entrypoints. No R2 binding is returned to the caller. */
export class MigrationArchiveReader extends WorkerEntrypoint<Env> {
  get(key:string) {return read(this.env,'migration',key);}
  list(input:{prefix:string;limit:number;cursor?:string}) {return list(this.env,'migration',input);}
  batch(input:{keys:string[]}) {return batch(this.env,'migration',input);}
}
export class AuthorityArchiveReader extends WorkerEntrypoint<Env> {
  get(key:string) {return read(this.env,'history',key);}
  list(input:{prefix:string;limit:number;cursor?:string}) {return list(this.env,'history',input);}
  batch(input:{keys:string[]}) {return batch(this.env,'history',input);}
}
export default {fetch():Response {return new Response('Not Found',{status:404});}};
