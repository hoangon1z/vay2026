import {verifyEncryptedRecords} from './encrypted-data.mjs';
import {DatabaseSync,backup} from 'node:sqlite';
import {randomBytes,createCipheriv,createDecipheriv,createHash,createHmac} from 'node:crypto';
import {readFileSync,writeFileSync,appendFileSync,createReadStream,createWriteStream,statSync,mkdirSync,mkdtempSync,rmSync,renameSync,existsSync,chmodSync} from 'node:fs';
import {pipeline} from 'node:stream/promises';
import {resolve,join,basename,dirname} from 'node:path';
import {verifyAudit} from './audit.mjs';
const MAGIC=Buffer.from('FWBK1\n');
function keyAt(path){if(!path)throw new Error('Backup/data/audit key paths are required.');const key=readFileSync(path);if(process.platform!=='win32'&&(statSync(path).mode&0o077)&&!(resolve(path).startsWith('/run/secrets/')&&!(statSync(path).mode&0o222)))throw new Error('Secret key file permissions must be 0600.');if(key.length!==32)throw new Error('Secret key must be 32 bytes.');return key;}
const fingerprint=key=>createHash('sha256').update(key).digest('hex');
async function fileHash(path){const hash=createHash('sha256');for await(const chunk of createReadStream(path))hash.update(chunk);return hash.digest('hex');}
export async function createBackup({dbPath,directory,backupKeyFile,dataKeyFile,auditKeyFile}){
 const key=keyAt(backupKeyFile),dataKey=keyAt(dataKeyFile),auditSecret=keyAt(auditKeyFile);
 mkdirSync(directory,{recursive:true,mode:0o700});const temporary=mkdtempSync(join(directory,'.backup-'));const snapshot=join(temporary,'snapshot.sqlite');
 const name='backup-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+randomBytes(4).toString('hex')+'.fwbak';const target=join(directory,name);const staged=join(temporary,name);
 const db=new DatabaseSync(dbPath,{readOnly:true});
 try{
  verifyAudit(db,auditSecret);let chain;await backup(db,snapshot);chmodSync(snapshot,0o600);
  const check=new DatabaseSync(snapshot,{readOnly:true});try{if(check.prepare('PRAGMA integrity_check').get().integrity_check!=='ok')throw new Error('Database integrity check failed.');chain=verifyAudit(check,auditSecret);verifyEncryptedRecords(check,dataKey);}finally{check.close();}
  const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);writeFileSync(staged,Buffer.concat([MAGIC,iv]),{flag:'wx',mode:0o600});
  await pipeline(createReadStream(snapshot),cipher,createWriteStream(staged,{flags:'a'}));appendFileSync(staged,cipher.getAuthTag());
  const manifest={version:1,file:name,createdAt:new Date().toISOString(),sha256:await fileHash(staged),dataKeyId:fingerprint(dataKey),auditKeyId:fingerprint(auditSecret),auditHead:chain.head,auditCount:chain.count};
  const document={...manifest,signature:createHmac('sha256',key).update(JSON.stringify(manifest)).digest('hex')};
  writeFileSync(staged+'.json',JSON.stringify(document,null,2),{flag:'wx',mode:0o600});renameSync(staged,target);renameSync(staged+'.json',target+'.json');return {file:target,manifest:target+'.json'};
 }finally{db.close();rmSync(temporary,{recursive:true,force:true});}
}
export async function restoreBackup({source,destination,backupKeyFile,dataKeyFile,auditKeyFile}){
 if(existsSync(destination)||existsSync(destination+'-wal')||existsSync(destination+'-shm'))throw new Error('Restore destination must not exist. Never overwrite a running database.');
 const key=keyAt(backupKeyFile),dataKey=keyAt(dataKeyFile),auditSecret=keyAt(auditKeyFile);
 const {signature,...manifest}=JSON.parse(readFileSync(source+'.json','utf8'));
 if(manifest.version!==1||manifest.sha256!==await fileHash(source)||signature!==createHmac('sha256',key).update(JSON.stringify(manifest)).digest('hex')||manifest.dataKeyId!==fingerprint(dataKey)||manifest.auditKeyId!==fingerprint(auditSecret))throw new Error('Backup integrity or secret key verification failed.');
 const bytes=statSync(source).size;if(bytes<MAGIC.length+12+16)throw new Error('Invalid backup.');
 const header=await new Promise((resolve,reject)=>{const stream=createReadStream(source,{start:0,end:MAGIC.length+12-1});const chunks=[];stream.on('data',chunk=>chunks.push(chunk));stream.on('end',()=>resolve(Buffer.concat(chunks)));stream.on('error',reject);});
 if(!header.subarray(0,MAGIC.length).equals(MAGIC))throw new Error('Invalid backup format.');
 const tag=await new Promise((resolve,reject)=>{const stream=createReadStream(source,{start:bytes-16});const chunks=[];stream.on('data',chunk=>chunks.push(chunk));stream.on('end',()=>resolve(Buffer.concat(chunks)));stream.on('error',reject);});
 mkdirSync(dirname(destination),{recursive:true,mode:0o700});const temporary=mkdtempSync(join(dirname(destination),'.restore-'));const staged=join(temporary,'restored.sqlite');
 try{
  const decipher=createDecipheriv('aes-256-gcm',key,header.subarray(MAGIC.length));decipher.setAuthTag(tag);
  await pipeline(createReadStream(source,{start:header.length,end:bytes-17}),decipher,createWriteStream(staged,{flags:'wx',mode:0o600}));
  const db=new DatabaseSync(staged,{readOnly:true});try{
   if(db.prepare('PRAGMA integrity_check').get().integrity_check!=='ok'||db.prepare('PRAGMA foreign_key_check').all().length)throw new Error('Restored database integrity check failed.');
   verifyEncryptedRecords(db,dataKey);const chain=verifyAudit(db,auditSecret);if(chain.head!==manifest.auditHead||chain.count!==manifest.auditCount)throw new Error('Restored audit chain does not match manifest.');
  }finally{db.close();}
  // Keys are intentionally never stored inside a database backup.
  if(existsSync(destination))throw new Error('Restore destination appeared while restoring.');
  renameSync(staged,destination);return {file:destination};
 }finally{rmSync(temporary,{recursive:true,force:true});}
}
if(process.argv[1]&&resolve(process.argv[1])===resolve(new URL(import.meta.url).pathname)){
 const args=Object.fromEntries(process.argv.slice(3).reduce((pairs,value,index,array)=>index%2===0?[...pairs,[value.replace(/^--/,''),array[index+1]]]:pairs,[]));
 try{const common={backupKeyFile:process.env.BACKUP_KEY_FILE,dataKeyFile:process.env.DATA_KEY_FILE||(process.env.DATABASE_PATH||'server/data/app.sqlite')+'.key',auditKeyFile:process.env.AUDIT_KEY_FILE||(process.env.DATABASE_PATH||'server/data/app.sqlite')+'.audit.key'};const result=process.argv[2]==='restore'?await restoreBackup({...common,source:resolve(args.source||''),destination:resolve(args.destination||'')}):await createBackup({...common,dbPath:resolve(process.env.DATABASE_PATH||'server/data/app.sqlite'),directory:resolve(args.directory||process.env.BACKUP_DIRECTORY||'backups')});console.log(JSON.stringify({event:'backup.'+process.argv[2],...result}));}catch(error){console.error(error.message);process.exitCode=1;}
}
