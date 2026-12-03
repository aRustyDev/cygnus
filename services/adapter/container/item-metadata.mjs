/** Return only validated fields; callers must treat the result as sensitive. */
export function readStagedMetadata(item, types, expectedItemId) {
  if (!item || typeof expectedItemId!=='string' || !expectedItemId || item.id!==expectedItemId || !Array.isArray(item.tags) || !item.tags.includes('cygnus-managed') || !Array.isArray(item.fields)) throw new Error('invalid staged item');
  const field=(id,type)=>{
    const values=item.fields.filter(entry=>entry && entry.id===id);
    if(values.length!==1 || values[0].fieldType!==type || typeof values[0].value!=='string') throw new Error('invalid staged item metadata');
    return values[0].value;
  };
  const operationId=field('operationId',types.Text),path=field('path',types.Text),rawVersion=field('version',types.Text);
  if(!/^[a-zA-Z0-9-]{1,128}$/.test(operationId) || !path || path.length>512 || !/^[1-9][0-9]*$/.test(rawVersion) || !Number.isSafeInteger(Number(rawVersion)) || item.title!==`cygnus:${operationId}`) throw new Error('invalid staged item metadata');
  const data=JSON.parse(field('data',types.Concealed));
  if(!data || typeof data!=='object' || Array.isArray(data)) throw new Error('invalid staged item data');
  return {operationId,path,version:Number(rawVersion),data};
}
