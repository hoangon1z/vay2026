import {readFileSync,writeFileSync,statSync} from 'node:fs';
import {resolve,dirname,relative} from 'node:path';
import {randomBytes} from 'node:crypto';
export function loadStorageKey({dbPath,production=false,keyFile=process.env.DATA_KEY_FILE}){
 if(dbPath===':memory:'&&!production&&!keyFile)return randomBytes(32);
 if(production&&!keyFile)throw new Error('Production requires DATA_KEY_FILE.');
 const path=resolve(keyFile||dbPath+'.key');
 if(production&&!relative(resolve(dirname(dbPath)),path).startsWith('..'))throw new Error('Production data key must be stored outside the database directory.');
 let key;
 try{key=readFileSync(path);}catch(error){
  if(error.code!=='ENOENT'||production||keyFile)throw error;
  // Never replace a missing key for an existing database: that would make documents unreadable.
  try{if(statSync(dbPath).size>0)throw new Error('Encryption key missing for existing database. Restore the original key.');}catch(check){if(check.code!=='ENOENT')throw check;}
  key=randomBytes(32);writeFileSync(path,key,{mode:0o600,flag:'wx'});
 }
 if(key.length!==32)throw new Error('Data encryption key must contain exactly 32 bytes.');
 if(process.platform!=='win32'&&(statSync(path).mode&0o077)&&!(production&&path.startsWith('/run/secrets/')&&!(statSync(dirname(path)).mode&0o022)&&!(statSync(path).mode&0o222)))throw new Error('Encryption key permissions must be 0600.');
 return key;
}
