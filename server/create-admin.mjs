import {auditKey,createAudit} from './audit.mjs';
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname,resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { setupAdminSchema,createAdminAccount } from './admin-schema.mjs';
const dbPath=resolve(process.env.DATABASE_PATH||'server/data/app.sqlite');
mkdirSync(dirname(dbPath),{recursive:true,mode:0o700});
const db=new DatabaseSync(dbPath);db.exec('PRAGMA foreign_keys=ON');
// Start the API once to create the application's core tables.
if(!db.prepare("SELECT name FROM sqlite_master WHERE name='users'").get())throw new Error('Hãy chạy npm run dev:api trước để khởi tạo cơ sở dữ liệu.');
const schema=setupAdminSchema(db);
let hidden=false;
const output=new Writable({write(chunk,_encoding,callback){if(!hidden)process.stdout.write(chunk);callback();}});
const rl=createInterface({input:process.stdin,output,terminal:!!process.stdin.isTTY});
try{
 const username=await rl.question('Tên quản trị viên: ');
 process.stdout.write('Mật khẩu mới (12–128 ký tự, không hiển thị): ');hidden=true;
 const password=await rl.question('');hidden=false;process.stdout.write('\n');
 const role=(await rl.question('Vai trò (owner/reviewer/finance/support/auditor) [owner]: ')).trim()||'owner';
 const audit=createAudit(db,auditKey(db,dbPath,{production:process.env.NODE_ENV==='production'}),{allowLegacy:schema.auditMigration});
 const id=await createAdminAccount(db,username.trim(),password,role);
 audit({id},'admin.provisioned',id,{role});
 process.stdout.write('Đã tạo quản trị viên. Mở /admin/dang-nhap để đăng nhập.\n');
}catch(error){process.stderr.write(error.code?.includes('SQLITE')?'Không tạo được quản trị viên; tên đăng nhập có thể đã tồn tại.\n':error.message+'\n');process.exitCode=1;}
finally{rl.close();db.close();}
