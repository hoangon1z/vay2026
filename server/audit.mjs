import {createHmac,randomBytes} from 'node:crypto';
import {readFileSync,writeFileSync,statSync} from 'node:fs';
import {resolve,dirname,relative} from 'node:path';
const signature=(key,row,previous)=>createHmac('sha256',key).update(JSON.stringify([previous,row.id,row.admin_id,row.action,row.target_id,row.metadata,row.created_at])).digest('hex');
export function auditKey(db,dbPath,{production=false,keyFile=process.env.AUDIT_KEY_FILE}={}){
 if(dbPath===':memory:'&&!production&&!keyFile)return randomBytes(32);
 const path=resolve(keyFile||dbPath+'.audit.key');
 if(production&&(!keyFile||!relative(resolve(dirname(dbPath)),path).startsWith('..')))throw new Error('Production requires a separate AUDIT_KEY_FILE outside the database directory.');
 let key;try{key=readFileSync(path);}catch(error){if(error.code!=='ENOENT'||production||keyFile)throw error;if(db.prepare("SELECT name FROM sqlite_master WHERE name='audit_chain_meta'").get())throw new Error('Audit key is missing. Restore it from secure backup.');key=randomBytes(32);writeFileSync(path,key,{mode:0o600,flag:'wx'});}
 if(key.length!==32||(process.platform!=='win32'&&(statSync(path).mode&0o077)&&!(production&&path.startsWith('/run/secrets/')&&!(statSync(dirname(path)).mode&0o022)&&!(statSync(path).mode&0o222))))throw new Error('Audit key must be 32 bytes with 0600 permissions.');return key;
}
export function verifyAudit(db,key){let previous='';let count=0;for(const row of db.prepare('SELECT * FROM admin_audit ORDER BY rowid').iterate()){if(row.previous_hash!==previous||row.entry_hash!==signature(key,row,previous))throw new Error('Audit chain integrity check failed.');previous=row.entry_hash;count++;}return {count,head:previous};}
export function createAudit(db,key,{allowLegacy=false}={}){
 if(!db.prepare("SELECT name FROM sqlite_master WHERE name='audit_chain_meta'").get()){
  if(!allowLegacy)throw new Error('Audit metadata is missing. Refusing to rebuild an existing audit chain.');
  db.exec('BEGIN IMMEDIATE');try{let previous='';for(const row of db.prepare('SELECT * FROM admin_audit ORDER BY rowid').all()){const hash=signature(key,row,previous);db.prepare('UPDATE admin_audit SET previous_hash=?,entry_hash=? WHERE id=?').run(previous,hash,row.id);previous=hash;}db.exec('CREATE TABLE audit_chain_meta(version INTEGER NOT NULL); INSERT INTO audit_chain_meta VALUES(1);');db.exec('COMMIT');}catch(error){db.exec('ROLLBACK');throw error;}
 }
 verifyAudit(db,key);
 db.exec(`CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON admin_audit BEGIN SELECT RAISE(ABORT,'Audit records are append-only'); END;
 CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON admin_audit BEGIN SELECT RAISE(ABORT,'Audit records are append-only'); END;`);
 return (admin,action,target,metadata={})=>{
  const previous=db.prepare('SELECT entry_hash FROM admin_audit ORDER BY rowid DESC LIMIT 1').get()?.entry_hash||'';
  const row={id:randomBytes(16).toString('hex'),admin_id:admin.id,action,target_id:target,metadata:JSON.stringify(metadata),created_at:new Date().toISOString()};
  const hash=signature(key,row,previous);db.prepare('INSERT INTO admin_audit(id,admin_id,action,target_id,metadata,created_at,previous_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?)').run(row.id,row.admin_id,row.action,row.target_id,row.metadata,row.created_at,previous,hash);
 };
}
