import {mkdirSync,writeFileSync,readFileSync,existsSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {resolve,join} from 'node:path';
const args=process.argv.slice(2),argument=name=>args[args.indexOf(name)+1];
try{
 if(!args.includes('--directory'))throw new Error('Pass --directory <protected directory outside the project>.');
 const directory=resolve(argument('--directory'));mkdirSync(directory,{recursive:true,mode:0o700});
 const db=process.env.DATABASE_PATH||'server/data/app.sqlite';
 for(const [name,flag,fallback]of [['data_key','--data-key-source',process.env.DATA_KEY_FILE||db+'.key'],['audit_key','--audit-key-source',process.env.AUDIT_KEY_FILE||db+'.audit.key'],['backup_key','--backup-key-source',process.env.BACKUP_KEY_FILE]]){
  const source=args.includes(flag)?argument(flag):fallback;
  if(name!=='backup_key'&&existsSync(db)&&(!source||!existsSync(source)))throw new Error('An existing database requires its original data/audit keys. Start the local application once and preserve those keys.');
  const key=source&&existsSync(source)?readFileSync(source):randomBytes(32);if(key.length!==32)throw new Error('Secret must be exactly 32 bytes.');
  writeFileSync(join(directory,name),key,{mode:0o600,flag:'wx'});
 }
 console.log('Secret files prepared. Values were not printed. Keep separate copies of this directory.');
}catch(error){console.error(error.code==='EEXIST'?'A secret file already exists. Nothing will overwrite it.':error.message);process.exitCode=1;}
