import { randomBytes,scrypt as scryptCallback } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt=promisify(scryptCallback);
export function setupAdminSchema(db){
 const auditMigration=!db.prepare('PRAGMA table_info(admin_audit)').all().some(column=>column.name==='entry_hash');
 db.exec(`CREATE TABLE IF NOT EXISTS admin_users(id TEXT PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,salt TEXT NOT NULL,created_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS admin_sessions(token_hash TEXT PRIMARY KEY,admin_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,expires_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS admin_audit(id TEXT PRIMARY KEY,admin_id TEXT NOT NULL,action TEXT NOT NULL,target_id TEXT NOT NULL,metadata TEXT NOT NULL,created_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS customer_names(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,payload BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS notification_proofs(notification_id TEXT PRIMARY KEY REFERENCES notifications(id) ON DELETE CASCADE,payload BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS withdrawal_pins(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,payload BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS customer_passwords(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,payload BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS customer_reviews(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,rating TEXT NOT NULL DEFAULT 'none',comment TEXT NOT NULL DEFAULT '');
 CREATE TABLE IF NOT EXISTS wallet_ledger(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),delta INTEGER NOT NULL,balance_after INTEGER NOT NULL,reason TEXT NOT NULL,created_at TEXT NOT NULL,operation_key TEXT UNIQUE NOT NULL);
 CREATE TABLE IF NOT EXISTS withdrawal_requests(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),amount INTEGER NOT NULL CHECK(amount>0),status TEXT NOT NULL,created_at TEXT NOT NULL,processed_at TEXT,reference TEXT,reason TEXT,bank_payload BLOB NOT NULL,operation_key TEXT UNIQUE NOT NULL);
 CREATE TABLE IF NOT EXISTS banners(id TEXT PRIMARY KEY,image TEXT NOT NULL,title TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,sort_order INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS banner_config(id INTEGER PRIMARY KEY CHECK(id=1),max_visible INTEGER NOT NULL DEFAULT 5,interval_ms INTEGER NOT NULL DEFAULT 4000);
 INSERT OR IGNORE INTO banner_config(id) VALUES(1);`);
 const addColumn=(table,name,definition)=>{if(!db.prepare('PRAGMA table_info('+table+')').all().some(c=>c.name===name))db.exec('ALTER TABLE '+table+' ADD COLUMN '+name+' '+definition);};
 addColumn('admin_audit','previous_hash',"TEXT NOT NULL DEFAULT ''");
 addColumn('admin_audit','entry_hash',"TEXT NOT NULL DEFAULT ''");
 addColumn('admin_users','role',"TEXT NOT NULL DEFAULT 'owner'");
 addColumn('admin_users','mfa_secret','BLOB');
 addColumn('admin_users','last_totp_counter','INTEGER NOT NULL DEFAULT -1');
 addColumn('admin_sessions','mfa_verified','INTEGER NOT NULL DEFAULT 0');
 addColumn('admin_sessions','reauth_until','INTEGER NOT NULL DEFAULT 0');
 addColumn('admin_sessions','last_active','INTEGER NOT NULL DEFAULT 0');
 db.exec('CREATE TABLE IF NOT EXISTS admin_recovery_codes(admin_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,code_hash TEXT NOT NULL,used_at INTEGER,PRIMARY KEY(admin_id,code_hash))');
 db.exec('CREATE TABLE IF NOT EXISTS admin_mfa_pending(admin_id TEXT PRIMARY KEY REFERENCES admin_users(id) ON DELETE CASCADE,payload BLOB NOT NULL,expires_at INTEGER NOT NULL)');
 const columns=db.prepare('PRAGMA table_info(wallet_loans)').all();
 if(!columns.some(c=>c.name==='consent_reference'))db.exec('ALTER TABLE wallet_loans ADD COLUMN consent_reference TEXT');
 if(!columns.some(c=>c.name==='months'))db.exec('ALTER TABLE wallet_loans ADD COLUMN months INTEGER');
 if(!columns.some(c=>c.name==='monthly_rate'))db.exec('ALTER TABLE wallet_loans ADD COLUMN monthly_rate REAL');
 if(!columns.some(c=>c.name==='operation_key'))db.exec('ALTER TABLE wallet_loans ADD COLUMN operation_key TEXT');
 db.exec('CREATE UNIQUE INDEX IF NOT EXISTS loan_operation_key ON wallet_loans(operation_key) WHERE operation_key IS NOT NULL');
 return {auditMigration};
}
export async function createAdminAccount(db,username,password,role='owner'){
 if(!['owner','reviewer','finance','support','auditor'].includes(role))throw new Error('Vai trò không hợp lệ.');
 if(!/^[a-zA-Z0-9_.-]{3,64}$/.test(username)||typeof password!=='string'||password.length<12||password.length>128)throw new Error('Tên đăng nhập 3–64 ký tự; mật khẩu 12–128 ký tự.');
 const salt=randomBytes(16).toString('hex');const derived=await scrypt(password,salt,64);
 const id=randomBytes(16).toString('hex');
 db.prepare('INSERT INTO admin_users(id,username,password_hash,salt,created_at,role) VALUES(?,?,?,?,?,?)').run(id,username,derived.toString('hex'),salt,Date.now(),role);return id;
}
