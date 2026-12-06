import { readFileSync } from 'node:fs';
export const profileOptions=JSON.parse(readFileSync(new URL('../src/features/account/profile-options.json',import.meta.url),'utf8'));
export function validImage(value,signature=false){
 if(typeof value!=='string'||value.length>(signature?1024*1024:4*1024*1024+100))return false;
 const match=/^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(value);
 if(!match||(signature&&match[1]!=='png'))return false;
 const bytes=Buffer.from(match[2],'base64');
 return (match[1]==='png'&&bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))||(match[1]==='jpeg'&&bytes[0]===255&&bytes[1]===216&&bytes[2]===255)||(match[1]==='webp'&&bytes.toString('ascii',0,4)==='RIFF'&&bytes.toString('ascii',8,12)==='WEBP');
}
const PROFILE_FIELDS={
 personal:['marital','address','income','purpose','email'],
 bank:['bank','otherBank','account','holder'],
 image:['fullName','document','front','back','selfie'],
 signature:['signature'],
};
function cleanProfileEntries(kind,body){
 const fields=PROFILE_FIELDS[kind];
 if(!Array.isArray(fields)||!body||typeof body!=='object'||Array.isArray(body))return null;
 const data={};
 for(const key of fields){
  const raw=body[key];
  if(raw!==undefined&&raw!==null&&typeof raw!=='string')return null;
  const clean=typeof raw==='string'?raw.trim():'';
  if(['front','back','selfie','signature'].includes(key)){
   if(clean&&!validImage(clean,key==='signature'))return null;
   data[key]=clean;
   continue;
  }
  const max=key==='address'?1000:500;
  if(clean.length>max)return null;
  data[key]=clean;
 }
 if(kind==='bank'&&data.bank!==profileOptions.banks.at(-1)&&!data.otherBank)delete data.otherBank;
 return data;
}
export function validateProfile(kind,body){
 return cleanProfileEntries(kind,body);
}
// Admin may save an unfinished section; keep the same permissive field rules.
export function validateProfileDraft(kind,body){
 const data=cleanProfileEntries(kind,body);
 if(!data)return null;
 for(const key of Object.keys(data)){if(!data[key])delete data[key];}
 return data;
}
