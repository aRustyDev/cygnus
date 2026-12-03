/**
 * Standalone, fail-closed state observation for a future v2 source protocol.
 * This is NOT a fence, an ABA detector, a PITR capture, or activation proof.
 * Callers must independently fence every writer/restore, verify the exact
 * object identity and lease, and bracket awaits with a non-rollback authority.
 * No existing migration or restore path invokes this module.
 */
type SqlValue = null | string | number | ArrayBuffer | Uint8Array;
type Row = Record<string, SqlValue>;
type SchemaObject = { type:'table'|'index'|'trigger'; name:string; tbl_name:string; sql:string };
type TableSpec = { name:string; columns:readonly string[]; validateRow:(row:Readonly<Row>)=>boolean };
export type SourceManifestSpec = {
  /** Stable identifier for the exact schema and validators; change on every contract change. */
  contract:string;
  objects:readonly SchemaObject[];
  tables:readonly TableSpec[];
};
type Storage = {
  sql:{exec<T = Record<string, SqlValue>>(sql:string, ...bindings:unknown[]):{toArray():T[]}};
  list(options:{limit:number}):Promise<Map<string, unknown>>;
  getAlarm():Promise<number|null>;
};
const MAX_OBJECTS=128, MAX_TABLES=64, MAX_COLUMNS=64, MAX_ROWS=4096, MAX_BYTES=4_000_000, MAX_CELL_BYTES=262_144;
const encoder=new TextEncoder();
const identifier=/^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
function fail():never { throw new Error('source state manifest unavailable'); }
function quote(name:string):string { if(!identifier.test(name)) fail();return `"${name}"`; }
function canonicalCell(value:SqlValue,storageClass:unknown,raw:SqlValue):readonly [string,string?] {
  if(storageClass!=='text' && raw!==null)fail();
  if(value===null && storageClass==='null')return ['null'];
  if(typeof value==='string' && storageClass==='text') {
    const textBytes=raw instanceof ArrayBuffer?new Uint8Array(raw):raw instanceof Uint8Array?raw:fail();
    if(textBytes.byteLength>MAX_CELL_BYTES)fail();
    let decoded:string;try{decoded=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(textBytes);}catch{return fail();}
    if(decoded!==value)fail();return ['text',value];
  }
  if(typeof value==='number' && (storageClass==='integer'||storageClass==='real')) {
    if(!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)) || (storageClass==='integer' && !Number.isInteger(value)))fail();
    return [storageClass,Object.is(value,-0)?'-0':value.toString()];
  }
  if(storageClass!=='blob')fail();
  let bytes:Uint8Array;
  if(value instanceof ArrayBuffer) bytes=new Uint8Array(value);
  else if(value instanceof Uint8Array) bytes=value;
  else return fail();
  if(bytes.byteLength>MAX_CELL_BYTES)fail();
  let binary='';for(const byte of bytes)binary+=String.fromCharCode(byte);
  return ['blob',btoa(binary)];
}
const compare=(a:string,b:string)=>a<b?-1:a>b?1:0;
/** Returns only an HMAC and size/count metadata, never plaintext state. */
export async function observeSourceManifest(storage:Storage,spec:SourceManifestSpec,key:string):Promise<{format:'cygnus.source-state.v1';tag:string;rows:number;bytes:number}> {
  if(!storage || !spec || typeof spec.contract!=='string' || !/^[A-Za-z0-9._-]{1,128}$/.test(spec.contract) || !Array.isArray(spec.objects) || !Array.isArray(spec.tables) || spec.objects.length>MAX_OBJECTS || spec.tables.length>MAX_TABLES || !/^[A-Za-z0-9+/]{43}=$/.test(key) || atob(key).length!==32 || btoa(atob(key))!==key) fail();
  const contract=spec.contract;
  let expectedSchemaBytes=0;
  const objects=spec.objects.map(o=>{
    if(!o || !['table','index','trigger'].includes(o.type) || !identifier.test(o.name) || !identifier.test(o.tbl_name) || typeof o.sql!=='string' || !o.sql || encoder.encode(o.sql).length>MAX_CELL_BYTES)fail();
    const entry=[o.type,o.name,o.tbl_name,o.sql];
    if((expectedSchemaBytes+=encoder.encode(JSON.stringify(entry)).byteLength)>MAX_BYTES)fail();
    return entry;
  }).sort((a,b)=>compare(a[1],b[1]));
  if(new Set(objects.map(o=>o[1])).size!==objects.length)fail();
  const tables=spec.tables.map(t=>{
    if(!t || !identifier.test(t.name) || !Array.isArray(t.columns) || !t.columns.length || t.columns.length>MAX_COLUMNS || typeof t.validateRow!=='function' || t.columns.some((c:unknown)=>typeof c!=='string' || !identifier.test(c) || (c.startsWith('__cygnus_type_') || c.startsWith('__cygnus_raw_'))) || new Set(t.columns).size!==t.columns.length)fail();
    return {name:t.name,columns:[...t.columns],validateRow:t.validateRow};
  }).sort((a,b)=>compare(a.name,b.name));
  if(new Set(tables.map(t=>t.name)).size!==tables.length || JSON.stringify(objects.filter(o=>o[0]==='table').map(o=>o[1]).sort(compare))!==JSON.stringify(tables.map(t=>t.name)))fail();
  for(const o of objects) if(!tables.some(t=>t.name===o[2]))fail();
  const emptyAux=async()=>{if((await storage.list({limit:1})).size!==0 || await storage.getAlarm()!==null)fail();};
  await emptyAux();
  // Everything below until the next await is synchronous: DO events cannot
  // interleave, but independent fencing remains a caller prerequisite.
  const snapshot=()=>{
  const schemaLimit=storage.sql.exec<{count:number;size:number;largest:number}>(`SELECT count(*) AS count, COALESCE(sum(length(CAST(type AS BLOB))+length(CAST(name AS BLOB))+length(CAST(tbl_name AS BLOB))+COALESCE(length(CAST(sql AS BLOB)),0)),0) AS size, COALESCE(max(COALESCE(length(CAST(sql AS BLOB)),0)),0) AS largest FROM (SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE NOT (name GLOB 'sqlite_autoindex_*' AND type='index' AND sql IS NULL) LIMIT ${MAX_OBJECTS+1})`).toArray();
  if(schemaLimit.length!==1 || schemaLimit[0].count!==objects.length || !Number.isSafeInteger(schemaLimit[0].size) || schemaLimit[0].size>MAX_BYTES || !Number.isSafeInteger(schemaLimit[0].largest) || schemaLimit[0].largest>MAX_CELL_BYTES)fail();
  const actual=storage.sql.exec<{type:string;name:string;tbl_name:string;sql:string|null}>("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE NOT (name GLOB 'sqlite_autoindex_*' AND type='index' AND sql IS NULL) ORDER BY name LIMIT ?",MAX_OBJECTS+1).toArray();
  if(actual.length>MAX_OBJECTS || JSON.stringify(actual.map(o=>[o.type,o.name,o.tbl_name,o.sql]))!==JSON.stringify(objects))fail();
  let totalRows=0, preflightBytes=0;
  const contents:unknown[]=[];
  for(const table of tables) {
    const columns=table.columns.map(quote),name=quote(table.name);
    const physical=storage.sql.exec<{name:string;hidden:number}>(`PRAGMA table_xinfo(${name})`).toArray();
    if(physical.length!==table.columns.length || physical.some((column,i)=>column.name!==table.columns[i] || column.hidden!==0))fail();
    const sizes=columns.map(c=>`COALESCE(length(CAST(${c} AS BLOB)),0)`);
    const aggregate=storage.sql.exec<{count:number;size:number;largest:number}>(`SELECT count(*) AS count, COALESCE(sum(${sizes.join('+')}),0) AS size, COALESCE(max(${sizes.length===1?sizes[0]:`max(${sizes.join(',')})`}),0) AS largest FROM (SELECT ${columns.join(',')} FROM ${name} LIMIT ${MAX_ROWS+1})`).toArray();
    const a=aggregate[0];
    if(aggregate.length!==1 || !a || !Number.isSafeInteger(a.count) || a.count<0 || !Number.isSafeInteger(a.size) || a.size<0 || !Number.isSafeInteger(a.largest) || a.largest>MAX_CELL_BYTES || (totalRows+=a.count)>MAX_ROWS || (preflightBytes+=a.size)>MAX_BYTES)fail();
    const aliases=table.columns.map((_,i)=>`__cygnus_type_${i}`);
    const rawAliases=table.columns.map((_,i)=>`__cygnus_raw_${i}`);
    const tagged=columns.flatMap((column,i)=>[`typeof(${column}) AS ${quote(aliases[i])}`,`CASE WHEN typeof(${column})='text' THEN CAST(${column} AS BLOB) ELSE NULL END AS ${quote(rawAliases[i])}`]);
    const result=storage.sql.exec<Row>(`SELECT ${columns.join(',')},${tagged.join(',')} FROM ${name} LIMIT ?`,a.count+1).toArray();
    if(result.length!==a.count)fail();
    const rows=result.map(row=>{
      if(!row || typeof row!=='object' || JSON.stringify(Object.keys(row).sort(compare))!==JSON.stringify([...table.columns,...aliases,...rawAliases].sort(compare)))fail();
      const cells=table.columns.map((column,i)=>canonicalCell(row[column],row[aliases[i]],row[rawAliases[i]]));
      const valueRow=Object.fromEntries(table.columns.map(column=>[column,row[column]]));
      if(table.validateRow(Object.freeze(valueRow))!==true)fail();
      return JSON.stringify(cells);
    }).sort(compare);
    contents.push([table.name,table.columns,rows]);
  }
  const body=JSON.stringify(['cygnus.source-state.v1',contract,objects,contents]);
  const bytes=encoder.encode(body);if(bytes.byteLength>MAX_BYTES)fail();
  return {body,bytes,rows:totalRows};
  };
  const first=snapshot();
  await emptyAux();
  if(snapshot().body!==first.body)fail();
  const cryptoKey=await crypto.subtle.importKey('raw',Uint8Array.from(atob(key),x=>x.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const mac=new Uint8Array(await crypto.subtle.sign('HMAC',cryptoKey,first.bytes));
  await emptyAux();
  if(snapshot().body!==first.body)fail();
  return {format:'cygnus.source-state.v1',tag:'hmac-sha256:v1:'+Array.from(mac,x=>x.toString(16).padStart(2,'0')).join(''),rows:first.rows,bytes:first.bytes.byteLength};
}
