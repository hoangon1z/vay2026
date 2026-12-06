import {DatabaseSync,backup} from 'node:sqlite';
import {readFileSync,mkdirSync,mkdtempSync,rmSync,renameSync,existsSync,chmodSync} from 'node:fs';
import {resolve,dirname,join} from 'node:path';
import {encryptRecord,decryptRecord,encryptedColumns,verifyEncryptedRecords} from './encrypted-data.mjs';
export async function rotateKey({dbPath,destination,oldKeyFile,newKeyFile}){
 if(resolve(dbPath)===resolve(destination)||existsSync(destination))throw new Error('Rotate to a new, nonexistent database path.');
 const oldKey=readFileSync(oldKeyFile),newKey=readFileSync(newKeyFile);if(oldKey.length!==32||newKey.length!==32||oldKey.equals(newKey))throw new Error('Distinct 32-byte old and new keys are required.');
 mkdirSync(dirname(destination),{recursive:true,mode:0o700});const temporary=mkdtempSync(join(dirname(destination),'.rotate-')),staged=join(temporary,'rotated.sqlite');const source=new DatabaseSync(dbPath,{readOnly:true});
 try{await backup(source,staged);chmodSync(staged,0o600);const db=new DatabaseSync(staged);
  try{verifyEncryptedRecords(db,oldKey);db.exec('PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE;');for(const [table,column]of encryptedColumns){if(!db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?").get(table))continue;for(const row of db.prepare(`SELECT rowid AS id,${column} AS value FROM ${table} WHERE ${column} IS NOT NULL`).iterate())db.prepare(`UPDATE ${table} SET ${column}=? WHERE rowid=?`).run(encryptRecord(decryptRecord(row.value,oldKey),newKey),row.id);}db.exec('COMMIT; VACUUM;');verifyEncryptedRecords(db,newKey);if(db.prepare('PRAGMA integrity_check').get().integrity_check!=='ok')throw new Error('Rotated database integrity check failed.');}catch(error){try{db.exec('ROLLBACK');}catch{}throw error;}finally{db.close();}
  if(existsSync(destination))throw new Error('Destination appeared while rotating.');renameSync(staged,destination);return {file:destination};
 }finally{source.close();rmSync(temporary,{recursive:true,force:true});}
}
if(process.argv[1]&&resolve(process.argv[1])===resolve(new URL(import.meta.url).pathname)){
 const values=process.argv.slice(2);const argument=name=>values[values.indexOf(name)+1];
 try{if(!values.includes('--offline')||!values.includes('--destination')||!values.includes('--new-key-file'))throw new Error('Stop the application, then pass --offline --destination <new.sqlite> --new-key-file <key path>.');const result=await rotateKey({dbPath:resolve(process.env.DATABASE_PATH||'server/data/app.sqlite'),destination:resolve(argument('--destination')),oldKeyFile:process.env.DATA_KEY_FILE||'server/data/app.sqlite.key',newKeyFile:resolve(argument('--new-key-file'))});console.log(JSON.stringify({event:'key.rotation-copy-ready',...result}));}catch(error){console.error(error.message);process.exitCode=1;}
}
