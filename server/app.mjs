import {encryptRecord,decryptRecord} from './encrypted-data.mjs';
import {sanitizeProfile} from './images.mjs';
import {loadStorageKey} from './storage-key.mjs';
import {validateProfile} from './profile-validation.mjs';
import { mountAdmin } from './admin.mjs';
import { readFileSync,statfsSync } from 'node:fs';
import {dirname} from 'node:path';
import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { DatabaseSync } from 'node:sqlite';
import { randomUUID, randomBytes, randomInt, scrypt as scryptCallback, createHash, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const hash = (text) => createHash('sha256').update(text).digest('hex');
const normalizePhone = (value) => typeof value === 'string' ? value.replace(/[\s()-]/g, '').replace(/^\+84/, '0') : '';
const validPhone = (phone) => /^0[35789]\d{8}$/.test(phone);
const validPassword = (password, minimum = 12) => typeof password === 'string' && password.length >= minimum && password.length <= 128;
const publicUser = (user) => ({ id: user.id, phone: user.phone });
const COOKIE = 'app_session';
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;

export function createAuthApp({ dbPath, allowedOrigins, production = false, keyFile, mfaAvailable = true, requireMfa = production, requireStepUp = production, auditKeyFile, trustProxy = false, challengeCode = () => String(randomInt(1000, 10000)) }) {
  const options = JSON.parse(readFileSync(new URL('../src/features/account/profile-options.json', import.meta.url), 'utf8'));
  const storageKey=loadStorageKey({dbPath,production,keyFile});
  const encrypt=data=>encryptRecord(data,storageKey);
  const decrypt=value=>decryptRecord(value,storageKey);
  const db = new DatabaseSync(dbPath);
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, phone TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS wallet_accounts (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance INTEGER NOT NULL DEFAULT 0 CHECK(balance >= 0),
      credit_score INTEGER CHECK(credit_score BETWEEN 0 AND 1000)
    );
    CREATE TABLE IF NOT EXISTS wallet_loans (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      amount INTEGER NOT NULL CHECK(amount > 0), status TEXT NOT NULL,
      created_at TEXT NOT NULL, repayment_date TEXT
    );
    CREATE TABLE IF NOT EXISTS loan_installments (
      id TEXT PRIMARY KEY, loan_id TEXT NOT NULL REFERENCES wallet_loans(id) ON DELETE CASCADE,
      installment_number INTEGER NOT NULL CHECK(installment_number > 0),
      due_date TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount > 0),
      UNIQUE(loan_id, installment_number)
    );
    CREATE TABLE IF NOT EXISTS loan_payments (
      id TEXT PRIMARY KEY, installment_id TEXT NOT NULL REFERENCES loan_installments(id),
      amount INTEGER NOT NULL CHECK(amount > 0), paid_at TEXT NOT NULL,
      provider_reference TEXT UNIQUE NOT NULL
    );
    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL,
      read_at TEXT
    );
    CREATE INDEX IF NOT EXISTS notifications_user ON notifications(user_id,created_at);
    CREATE TABLE IF NOT EXISTS profile_submissions (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL, payload BLOB NOT NULL, updated_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, kind)
    );
    CREATE TABLE IF NOT EXISTS verification_status (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      image_verified INTEGER NOT NULL DEFAULT 0 CHECK(image_verified IN (0,1)),
      personal_verified INTEGER NOT NULL DEFAULT 0 CHECK(personal_verified IN (0,1)),
      bank_verified INTEGER NOT NULL DEFAULT 0 CHECK(bank_verified IN (0,1)),
      signature_verified INTEGER NOT NULL DEFAULT 0 CHECK(signature_verified IN (0,1))
    );`);
  const challenges = new Map();
  const app = express();
  app.disable('x-powered-by');
  let inFlight=0,largeInFlight=0;
  const diskReady=()=>{if(!production||dbPath===':memory:')return true;const stat=statfsSync(dirname(dbPath));return stat.bavail*stat.bsize>=256*1024*1024;};
  app.use('/api',(req,res,next)=>{
    if(req.path==='/health'||req.path==='/ready')return next();
    const large=(req.method==='POST'&&(/^(\/auth\/profile\/|\/admin\/customers-export$|\/admin\/banners$|\/admin\/customers\/[^/]+\/(?:profile\/|edit$))/.test(req.path)));
    if(inFlight>=32||(large&&largeInFlight>=2)){res.set({'Retry-After':'2','Connection':'close'});return res.status(503).json({message:'Hệ thống đang bận. Vui lòng thử lại sau.'});}
    if(req.method!=='GET'&&!diskReady())return res.status(503).json({message:'Hệ thống tạm dừng ghi dữ liệu. Vui lòng thử lại sau.'});
    inFlight++;if(large)largeInFlight++;let released=false;const release=()=>{if(released)return;released=true;inFlight--;if(large)largeInFlight--;};res.once('finish',release);res.once('close',release);next();
  });
  app.use((req,res,next)=>{const requestId=randomUUID();const start=Date.now();res.set('X-Request-ID',requestId);res.on('finish',()=>{if(production)console.log(JSON.stringify({event:'http.request',requestId,method:req.method,route:req.route?.path||'/unmatched',status:res.statusCode,durationMs:Date.now()-start}));});next();});
  app.use('/api',(req,res,next)=>{if(production&&!req.secure)return res.status(400).json({message:'Yêu cầu cần kết nối HTTPS.'});next();});
  if(trustProxy)app.set('trust proxy',trustProxy);
  app.use('/api',rateLimit({windowMs:60000,limit:600,standardHeaders:'draft-8',legacyHeaders:false,message:{message:'Quá nhiều yêu cầu. Vui lòng thử lại sau.'}}));
  app.use(helmet());
  app.use('/api', (_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  app.use('/api', (req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    if (!allowedOrigins.includes(req.get('origin'))) return res.status(403).json({ message: 'Yêu cầu không hợp lệ. Vui lòng tải lại trang.' });
    if (!req.is('application/json')) return res.status(415).json({ message: 'Định dạng yêu cầu không hợp lệ.' });
    next();
  });
  app.use('/api/auth/profile', (req, res, next) => { if (!currentUser(req)) return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'}); next(); }, express.json({limit:'14mb', strict:true}));
  const {atomic, audit} = mountAdmin(app,{db,encrypt,decrypt,notify,production,mfaAvailable,requireMfa,requireStepUp,dbPath,auditKeyFile});
  // Apply the new completion policy to previously validated submissions once.
  // Subsequent admin revocations remain incomplete until the profile is saved again.
  db.exec('CREATE TABLE IF NOT EXISTS app_migrations (id TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)');
  atomic(()=>{
    const applied=db.prepare('INSERT OR IGNORE INTO app_migrations VALUES(?,?)').run('home-banners-dec04-v1',Date.now());
    if(!applied.changes)return;
    db.exec('UPDATE banners SET sort_order=sort_order+4; UPDATE banner_config SET max_visible=MAX(4,max_visible) WHERE id=1');
    const insert=db.prepare('INSERT INTO banners(id,image,title,enabled,sort_order,created_at) VALUES(?,?,?,1,?,?)');
    const titles=['Giới thiệu khách hàng, nhận thưởng','Mở thẻ Sung Túc – Siêu bão quà khủng','Thanh toán qua QR Đa Năng (VietQR)','Nâng hạn mức, vững tài chính'];
    titles.forEach((title,index)=>insert.run('home-dec04-'+(index+1),'/assets/home-banners/'+(index+1)+'.jpg',title,index,new Date().toISOString()));
  });
  if(!db.prepare('SELECT id FROM app_migrations WHERE id=?').get('profile-save-completes-v1')) atomic(()=>{
    db.exec('INSERT OR IGNORE INTO verification_status(user_id) SELECT DISTINCT user_id FROM profile_submissions');
    let completed = 0;
    for(const kind of ['image','personal','bank','signature']) {
      const column = kind + '_verified';
      completed += db.prepare(`UPDATE verification_status SET ${column}=1 WHERE ${column}=0 AND user_id IN (SELECT user_id FROM profile_submissions WHERE kind=?)`).run(kind).changes;
    }
    db.prepare('INSERT INTO app_migrations VALUES(?,?)').run('profile-save-completes-v1',Date.now());
    audit({id:'system'},'system.profile-completion-policy','profile-save-completes-v1',{completedSteps:completed});
  });

  app.use(express.json({ limit: '8kb', strict: true }));
  const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-8', legacyHeaders: false,
    message: { message: 'Bạn đã thử quá nhiều lần. Vui lòng thử lại sau 15 phút.' } });
  const captchaLimit = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: 'draft-8', legacyHeaders: false,
    message: { message: 'Vui lòng đợi một phút trước khi lấy mã mới.' } });

  function issueSession(res, userId) {
    const token = randomBytes(32).toString('base64url');
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
    db.prepare('INSERT INTO sessions VALUES (?, ?, ?)').run(hash(token), userId, Date.now() + SESSION_MS);
    res.cookie(COOKIE, token, { httpOnly: true, secure: production, sameSite: 'lax', path: '/api', maxAge: SESSION_MS });
  }
  function tokenFrom(req) {
    const value = (req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(COOKIE + '='));
    return value?.slice(COOKIE.length + 1) || '';
  }
  function currentUser(req) {
    const token = tokenFrom(req);
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return undefined;
    return db.prepare('SELECT users.id, users.phone FROM users JOIN sessions ON sessions.user_id = users.id WHERE sessions.token_hash = ? AND sessions.expires_at > ?').get(hash(token), Date.now());
  }

  function notify(userId,title,message) {
    const id=randomBytes(16).toString('hex');
    db.prepare('INSERT INTO notifications VALUES (?,?,?,?,?,NULL)').run(id,userId,title,message,new Date().toISOString());
    return id;
  }
  app.get('/api/auth/notifications',(req,res)=>{
    const user=currentUser(req);
    if(!user)return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    const rows=db.prepare('SELECT id,title,message,created_at,read_at,EXISTS(SELECT 1 FROM notification_proofs WHERE notification_id=notifications.id) AS hasProof FROM notifications WHERE user_id=? ORDER BY created_at DESC,id').all(user.id);
    res.json({notifications:rows.map(row=>({id:row.id,title:row.title,message:row.message,createdAt:row.created_at,hasProof:!!row.hasProof,read:!!row.read_at}))});
  });
  app.get('/api/auth/notifications/:id/proof',(req,res)=>{
    const user=currentUser(req);
    if(!user)return res.sendStatus(401);
    const row=db.prepare('SELECT p.payload FROM notification_proofs p JOIN notifications n ON n.id=p.notification_id WHERE n.id=? AND n.user_id=?').get(req.params.id,user.id);
    if(!row)return res.sendStatus(404);
    const [prefix,bytes]=decrypt(row.payload).split(',');
    res.type(prefix.slice(5,-7)).send(Buffer.from(bytes,'base64'));
  });
  app.post('/api/auth/notifications/read',(req,res)=>{
    const user=currentUser(req);
    if(!user)return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    if(req.body?.all===true){
      db.prepare('UPDATE notifications SET read_at=? WHERE user_id=? AND read_at IS NULL').run(new Date().toISOString(),user.id);
    }else if(typeof req.body?.id==='string'){
      const item=db.prepare('SELECT id FROM notifications WHERE id=? AND user_id=?').get(req.body.id,user.id);
      if(!item)return res.status(404).json({message:'Không tìm thấy thông báo.'});
      db.prepare('UPDATE notifications SET read_at=COALESCE(read_at,?) WHERE id=? AND user_id=?').run(new Date().toISOString(),item.id,user.id);
    }else return res.status(400).json({message:'Yêu cầu không hợp lệ.'});
    res.status(204).end();
  });
  const passwordLimit=rateLimit({windowMs:15*60*1000,limit:10,message:{message:'Bạn đã thử quá nhiều lần. Vui lòng thử lại sau 15 phút.'}});
  app.post('/api/auth/change-password',passwordLimit,async(req,res)=>{
    const user=currentUser(req);
    if(!user)return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    const {currentPassword,newPassword,confirmPassword}=req.body||{};
    if(typeof currentPassword!=='string'||!currentPassword.length||currentPassword.length>128||!validPassword(newPassword))return res.status(400).json({message:'Mật khẩu mới cần từ 12 đến 128 ký tự.'});
    if(newPassword!==confirmPassword)return res.status(400).json({message:'Mật khẩu xác nhận chưa khớp.'});
    if(newPassword===currentPassword)return res.status(400).json({message:'Mật khẩu mới phải khác mật khẩu hiện tại.'});
    const saved=db.prepare('SELECT password_hash,salt FROM users WHERE id=?').get(user.id);
    const derived=await scrypt(currentPassword,saved.salt,64);
    if(!timingSafeEqual(derived,Buffer.from(saved.password_hash,'hex')))return res.status(400).json({message:'Mật khẩu hiện tại chưa đúng.'});
    const salt=randomBytes(16).toString('hex');const nextHash=await scrypt(newPassword,salt,64);
    if(!currentUser(req))return res.status(401).json({message:'Phiên đăng nhập đã hết hạn.'});
    db.exec('BEGIN IMMEDIATE');
    try{
      const updated=db.prepare('UPDATE users SET password_hash=?,salt=? WHERE id=? AND password_hash=?').run(nextHash.toString('hex'),salt,user.id,saved.password_hash);
      if(updated.changes!==1){db.exec('ROLLBACK');return res.status(409).json({message:'Mật khẩu đã được thay đổi. Vui lòng đăng nhập lại.'});}
      db.prepare('INSERT INTO customer_passwords(user_id,payload) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload').run(user.id,encrypt({password:newPassword}));
      db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
      notify(user.id,'Mật khẩu đã được thay đổi','Mật khẩu tài khoản vừa được cập nhật. Các phiên đăng nhập trước đó đã kết thúc.');
      db.exec('COMMIT');
    }catch(error){db.exec('ROLLBACK');throw error;}
    res.clearCookie(COOKIE,{httpOnly:true,secure:production,sameSite:'lax',path:'/api'});
    res.status(204).end();
  });
  app.get('/api/banners',(_req,res)=>{
    const config=db.prepare('SELECT * FROM banner_config WHERE id=1').get();
    const banners=db.prepare('SELECT id,image,title FROM banners WHERE enabled=1 ORDER BY sort_order,created_at LIMIT ?').all(config.max_visible);
    res.json({banners,intervalMs:config.interval_ms});
  });
  app.post('/api/auth/loan-applications',(req,res)=>{
    const user=currentUser(req);if(!user)return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    if(!verificationFor(user.id).complete)return res.status(403).json({message:'Vui lòng hoàn tất cả 4 mục xác minh.'});
    const {amount,months,operationKey}=req.body||{};
    if(!Number.isSafeInteger(amount)||amount<50000000||amount>1000000000||amount%1000000||![6,12,24,36,48].includes(months)||typeof operationKey!=='string'||operationKey.length<16||operationKey.length>100)return res.status(400).json({message:'Thông tin đăng ký vay chưa hợp lệ.'});
    const existing=db.prepare('SELECT id,user_id,amount,months FROM wallet_loans WHERE operation_key=?').get(operationKey);
    if(existing){if(existing.user_id!==user.id||existing.amount!==amount||existing.months!==months)return res.status(409).json({message:'Mã yêu cầu không khớp.'});return res.json({id:existing.id});}
    if(db.prepare("SELECT id FROM wallet_loans WHERE user_id=? AND status='pending'").get(user.id))return res.status(409).json({message:'Bạn đã có hồ sơ đang chờ duyệt. Vui lòng kiểm tra Lịch sử vay.'});
    let loanId;
    db.exec('BEGIN IMMEDIATE');try{
      const occupied = db.prepare('SELECT 1 FROM wallet_loans WHERE id=?');
      for (let attempt=0; attempt<100; attempt++) {
        const candidate='MA'+String(randomInt(1000000)).padStart(6,'0');
        if (!occupied.get(candidate)) { loanId=candidate; break; }
      }
      if (!loanId) throw Object.assign(new Error('Chưa cấp được mã hợp đồng. Vui lòng thử lại.'),{status:503});
      db.prepare("INSERT INTO wallet_loans(id,user_id,amount,status,created_at,months,monthly_rate,operation_key) VALUES(?,?,?,'pending',?,?,?,?)").run(loanId,user.id,amount,new Date().toISOString(),months,0.005,operationKey);
      notify(user.id,'Đã nhận hồ sơ vay',`Hồ sơ ${loanId} đã được tiếp nhận và đang chờ xét duyệt.`);db.exec('COMMIT');
    }catch(error){db.exec('ROLLBACK');throw error;}
    res.status(201).json({id:loanId});
  });
  app.get('/api/auth/withdrawals',(req,res)=>{
    const user=currentUser(req);if(!user)return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    res.json({records:db.prepare('SELECT id,amount,status,created_at AS createdAt,reference,reason FROM withdrawal_requests WHERE user_id=? ORDER BY created_at DESC').all(user.id)});
  });
  app.post('/api/auth/withdrawals',passwordLimit,(req,res)=>{
    const user=currentUser(req);if(!user)return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    if(!verificationFor(user.id).complete)return res.status(403).json({message:'Vui lòng hoàn tất xác minh hồ sơ trước khi rút tiền.'});
    const {amount,operationKey}=req.body||{};
    if(!Number.isSafeInteger(amount)||amount<=0||amount>1000000000000||typeof operationKey!=='string'||operationKey.length<16||operationKey.length>100)return res.status(400).json({message:'Số tiền hoặc mã yêu cầu chưa hợp lệ.'});
    const prior=db.prepare('SELECT id,user_id,amount FROM withdrawal_requests WHERE operation_key=?').get(operationKey);
    if(prior){if(prior.user_id!==user.id||prior.amount!==amount)return res.status(409).json({message:'Mã yêu cầu không khớp.'});return res.json({id:prior.id});}
    const bank=db.prepare("SELECT payload FROM profile_submissions WHERE user_id=? AND kind='bank'").get(user.id);
    if(!bank)return res.status(400).json({message:'Chưa có tài khoản ngân hàng nhận tiền.'});
    const requestId='W'+randomBytes(8).toString('hex').toUpperCase();
    db.exec('BEGIN IMMEDIATE');try{
      const stored=db.prepare('SELECT payload FROM withdrawal_pins WHERE user_id=?').get(user.id);
      const pin=req.body.pin;
      if(!stored||typeof pin!=='string'||!/^\d{6}$/.test(pin)||!timingSafeEqual(Buffer.from(pin),Buffer.from(decrypt(stored.payload)))){
       db.exec('ROLLBACK');return res.status(403).json({message:'Mã rút tiền không đúng hoặc chưa được cấp.'});
      }
      const next=String((Number(pin)+randomInt(1,1000000))%1000000).padStart(6,'0');
      db.prepare('UPDATE withdrawal_pins SET payload=? WHERE user_id=?').run(encrypt(next),user.id);
      const updated=db.prepare('UPDATE wallet_accounts SET balance=balance-? WHERE user_id=? AND balance>=?').run(amount,user.id,amount);
      if(!updated.changes){db.exec('ROLLBACK');return res.status(409).json({message:'Số dư khả dụng không đủ.'});}
      const balance=db.prepare('SELECT balance FROM wallet_accounts WHERE user_id=?').get(user.id).balance;
      db.prepare("INSERT INTO withdrawal_requests(id,user_id,amount,status,created_at,bank_payload,operation_key) VALUES(?,?,?,'pending',?,?,?)").run(requestId,user.id,amount,new Date().toISOString(),bank.payload,operationKey);
      db.prepare('INSERT INTO wallet_ledger VALUES(?,?,?,?,?,?,?)').run(randomBytes(16).toString('hex'),user.id,-amount,balance,'Giữ tiền cho yêu cầu rút '+requestId,new Date().toISOString(),'withdrawal:'+requestId);
      notify(user.id,'Đã tiếp nhận yêu cầu rút tiền',`Yêu cầu ${requestId} đang chờ xử lý. Số tiền ${amount.toLocaleString('vi-VN')} VND đã được giữ khỏi số dư khả dụng.`);db.exec('COMMIT');
    }catch(error){db.exec('ROLLBACK');throw error;}
    res.status(201).json({id:requestId});
  });
  app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));
  app.get('/api/ready',(_req,res)=>{try{db.prepare('SELECT 1').get();if(!diskReady())return res.status(503).json({status:'unavailable'});res.json({status:'ready'});}catch{res.status(503).json({status:'unavailable'});}});
  app.get('/api/auth/challenge', captchaLimit, (_req, res) => {
    for (const [key, value] of challenges) if (value.expires <= Date.now()) challenges.delete(key);
    if (challenges.size >= 5000) return res.status(503).json({ message: 'Hệ thống đang bận, vui lòng thử lại.' });
    const id = randomBytes(24).toString('hex');
    const code = challengeCode();
    challenges.set(id, { hash: hash(code), expires: Date.now() + 5 * 60 * 1000 });
    const colors = ['#f78100', '#11a983', '#dc4b5d', '#eaa023'];
    const digits = code.split('').map((digit, i) => `<text x="${18 + i * 33}" y="37" fill="${colors[i]}" transform="rotate(${randomInt(-15, 16)} ${18 + i * 33} 30)">${digit}</text>`).join('');
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="160" height="54" viewBox="0 0 160 54"><rect width="160" height="54" rx="12" fill="#f7f9fc"/><path d="M5 43L150 13M4 12L151 48" stroke="#b8c6d2"/><g font-family="sans-serif" font-size="34" font-weight="bold">${digits}</g></svg>`;
    res.json({ id, image: 'data:image/svg+xml;base64,' + Buffer.from(svg).toString('base64') });
  });
  app.post('/api/auth/register', authLimit, async (req, res) => {
    const { password, confirmPassword, challengeId, challengeAnswer } = req.body || {};
    const phone = normalizePhone(req.body?.phone);
    const challenge = challenges.get(challengeId);
    challenges.delete(challengeId);
    if (!challenge || challenge.expires <= Date.now() || typeof challengeAnswer !== 'string' || hash(challengeAnswer) !== challenge.hash) {
      return res.status(400).json({ message: 'Mã xác nhận sai hoặc đã hết hạn. Vui lòng lấy mã mới.' });
    }
    if (!validPhone(phone)) return res.status(400).json({ message: 'Vui lòng nhập số điện thoại Việt Nam hợp lệ.' });
    if (!validPassword(password, 6)) return res.status(400).json({ message: 'Mật khẩu cần từ 6 đến 128 ký tự.' });
    if (password !== confirmPassword) return res.status(400).json({ message: 'Mật khẩu xác nhận chưa khớp.' });
    const salt = randomBytes(16).toString('hex');
    const derived = await scrypt(password, salt, 64);
    const user = { id: randomBytes(16).toString('hex'), phone };
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?)').run(user.id, phone, derived.toString('hex'), salt, Date.now());
      db.prepare('INSERT INTO customer_passwords(user_id,payload) VALUES (?, ?)').run(user.id, encrypt({ password }));
      notify(user.id,'Chào mừng bạn','Tài khoản đã được tạo. Bạn có thể cập nhật thông tin hồ sơ trong mục Thông tin.');
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      if (String(error.message).includes('UNIQUE constraint failed')) return res.status(409).json({ message: 'Không thể tạo tài khoản với thông tin này. Nếu đã đăng ký, vui lòng đăng nhập.' });
      throw error;
    }
    issueSession(res, user.id);
    res.status(201).json({ user });
  });
  app.post('/api/auth/login', authLimit, async (req, res) => {
    const phone = normalizePhone(req.body?.phone);
    const password = req.body?.password;
    if (!validPhone(phone) || typeof password !== 'string' || password.length > 128 || !password.length) return res.status(401).json({ message: 'Số điện thoại hoặc mật khẩu chưa đúng.' });
    const user = db.prepare('SELECT * FROM users WHERE phone = ?').get(phone);
    const derived = await scrypt(password, user?.salt || 'dummy-account-verification', 64);
    const expected = user ? Buffer.from(user.password_hash, 'hex') : Buffer.alloc(64);
    if (!timingSafeEqual(derived, expected) || !user) return res.status(401).json({ message: 'Số điện thoại hoặc mật khẩu chưa đúng.' });
    // Rotate any existing session instead of retaining a previous user's cookie.
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hash(tokenFrom(req)));
    issueSession(res, user.id);
    res.json({ user: publicUser(user) });
  });
  app.get('/api/auth/me', (req, res) => {
    const user = currentUser(req);
    if (!user) return res.status(401).json({ message: 'Vui lòng đăng nhập để tiếp tục.' });
    const saved=db.prepare('SELECT payload FROM customer_names WHERE user_id=?').get(user.id);
    res.json({ user: {...publicUser(user),fullName:saved?decrypt(saved.payload).name:''} });
  });
  // A validated, stored profile step is completed immediately under the current policy.
  function verificationFor(userId) {
    const row = db.prepare('SELECT * FROM verification_status WHERE user_id = ?').get(userId);
    const steps = {
      image: row?.image_verified === 1, personal: row?.personal_verified === 1,
      bank: row?.bank_verified === 1, signature: row?.signature_verified === 1,
    };
    const submitted = Object.fromEntries(db.prepare('SELECT kind FROM profile_submissions WHERE user_id=?').all(userId).map(row => [row.kind,true]));
    return { steps, submitted, complete: Object.values(steps).every(Boolean) };
  }
  app.get('/api/auth/verification', (req, res) => {
    const user = currentUser(req);
    if (!user) return res.status(401).json({ message: 'Vui lòng đăng nhập để tiếp tục.' });
    res.json({ verification: verificationFor(user.id) });
  });
  const profileKinds = ['image','personal','bank','signature'];
  const validImage = (value, signature = false) => {
    if (typeof value !== 'string' || value.length > (signature ? 1024*1024 : 4*1024*1024+100)) return false;
    const match = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(value);
    if (!match || (signature && match[1] !== 'png')) return false;
    const bytes = Buffer.from(match[2], 'base64');
    return (match[1] === 'png' && bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10]))) ||
      (match[1] === 'jpeg' && bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255) ||
      (match[1] === 'webp' && bytes.toString('ascii',0,4) === 'RIFF' && bytes.toString('ascii',8,12) === 'WEBP');
  };
  app.get('/api/auth/loans', (req, res) => {
    const user=currentUser(req);
    if(!user) return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    const today=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Ho_Chi_Minh',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
    const records=db.prepare('SELECT id,amount,status,created_at,months,monthly_rate FROM wallet_loans WHERE user_id=? ORDER BY created_at DESC, id').all(user.id);
    const schedule=db.prepare(`SELECT i.*,COALESCE(SUM(p.amount),0) AS paid
      FROM loan_installments i JOIN wallet_loans l ON l.id=i.loan_id
      LEFT JOIN loan_payments p ON p.installment_id=i.id WHERE l.user_id=?
      GROUP BY i.id ORDER BY i.due_date,i.installment_number`).all(user.id);
    const loans=records.map(loan=>{
      const installments=schedule.filter(item=>item.loan_id===loan.id).map(item=>{
        const remaining=Math.max(0,item.amount-item.paid);
        return {id:item.id,loanId:loan.id,number:item.installment_number,dueDate:item.due_date,amount:item.amount,paid:item.paid,remaining,
          status:remaining===0?'paid':item.due_date<today?'overdue':'upcoming'};
      });
      return {id:loan.id,amount:loan.amount,status:loan.status,createdAt:loan.created_at,months:loan.months,monthlyRate:loan.monthly_rate,installments,outstanding:installments.reduce((sum,item)=>sum+item.remaining,0)};
    });
    const payments=db.prepare(`SELECT p.id,p.installment_id,p.amount,p.paid_at,i.loan_id FROM loan_payments p
      JOIN loan_installments i ON i.id=p.installment_id JOIN wallet_loans l ON l.id=i.loan_id
      WHERE l.user_id=? ORDER BY p.paid_at DESC,p.id`).all(user.id).map(row=>({id:row.id,loanId:row.loan_id,installmentId:row.installment_id,amount:row.amount,paidAt:row.paid_at}));
    res.json({loans,payments,paymentEnabled:false});
  });
  app.get('/api/auth/wallet', (req, res) => {
    const user = currentUser(req);
    if (!user) return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    const account = db.prepare('SELECT balance, credit_score FROM wallet_accounts WHERE user_id=?').get(user.id);
    const rows = db.prepare('SELECT id,amount,status,created_at,months FROM wallet_loans WHERE user_id=? ORDER BY created_at DESC,id').all(user.id);
    const balance = account?.balance ?? 0;
    const nextInstallment=db.prepare(`SELECT i.due_date FROM loan_installments i JOIN wallet_loans l ON l.id=i.loan_id
      LEFT JOIN loan_payments p ON p.installment_id=i.id WHERE l.user_id=? AND l.status IN ('active','disbursed')
      GROUP BY i.id HAVING i.amount>COALESCE(SUM(p.amount),0) ORDER BY i.due_date,i.installment_number LIMIT 1`).get(user.id);
    const repaymentDate = nextInstallment?.due_date ?? null;
    res.json({wallet:{balance,creditScore:account?.credit_score ?? null,repaymentDate,
      loans:rows.map(row=>({id:row.id,amount:row.amount,status:row.status,createdAt:row.created_at,months:row.months})),
      withdrawal:{enabled:balance>0&&verificationFor(user.id).complete,reason:balance===0?'Bạn chưa có số dư khả dụng để rút.':!verificationFor(user.id).complete?'Vui lòng hoàn tất xác minh hồ sơ.':'Yêu cầu rút tiền sẽ được xử lý và đối soát bởi quản trị viên.'}
    }});
  });
  app.get('/api/auth/profile/:kind', (req, res) => {
    const user = currentUser(req);
    if (!user) return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    if (!profileKinds.includes(req.params.kind)) return res.status(404).json({message:'Không tìm thấy mục hồ sơ.'});
    const row = db.prepare('SELECT payload FROM profile_submissions WHERE user_id=? AND kind=?').get(user.id, req.params.kind);
    res.json({data: row ? decrypt(row.payload) : null, status: row ? (verificationFor(user.id).steps[req.params.kind] ? 'approved' : 'needs_update') : 'empty'});
  });
  app.post('/api/auth/profile/:kind', rateLimit({windowMs:60000,limit:60,message:{message:'Bạn thao tác quá nhanh. Vui lòng thử lại sau ít phút.'}}), async (req, res) => {
    const user = currentUser(req);
    if (!user) return res.status(401).json({message:'Vui lòng đăng nhập để tiếp tục.'});
    const kind = req.params.kind;
    if (!profileKinds.includes(kind)) return res.status(404).json({message:'Không tìm thấy mục hồ sơ.'});
    const validated = validateProfile(kind, req.body || {});
    if (!validated) return res.status(400).json({message:'Dữ liệu hồ sơ chưa hợp lệ.'});
    const data = await sanitizeProfile(kind, validated);
    if(!currentUser(req))return res.status(401).json({message:'Phiên đăng nhập đã hết hạn.'});
    db.exec('BEGIN IMMEDIATE');
    try {
      if(db.prepare('SELECT 1 FROM profile_submissions WHERE user_id=? AND kind=?').get(user.id,kind)){
       db.exec('ROLLBACK');return res.status(403).json({message:'Thông tin đã lưu. Vui lòng liên hệ quản trị viên để chỉnh sửa.'});
      }
      db.prepare('INSERT INTO profile_submissions VALUES (?,?,?,?) ON CONFLICT(user_id,kind) DO UPDATE SET payload=excluded.payload, updated_at=MAX(profile_submissions.updated_at+1,excluded.updated_at)').run(user.id, kind, encrypt(data), Date.now());
      if(kind==='image')db.prepare('INSERT INTO customer_names VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload').run(user.id,encrypt({name:data.fullName}));
      // Save and complete the validated step in the same transaction.
      db.prepare('INSERT OR IGNORE INTO verification_status (user_id) VALUES (?)').run(user.id);
      db.prepare('UPDATE verification_status SET ' + ({image:'image_verified', personal:'personal_verified', bank:'bank_verified', signature:'signature_verified'}[kind]) + '=1 WHERE user_id=?').run(user.id);
      notify(user.id,'Đã tiếp nhận thông tin hồ sơ','Thông tin ' + ({image:'giấy tờ',personal:'cá nhân',bank:'ngân hàng',signature:'chữ ký'}[kind]) + ' đã được lưu và hoàn tất.');
      db.exec('COMMIT');
    } catch(error) { db.exec('ROLLBACK'); throw error; }
    res.json({status:'approved', message:'Đã lưu và hoàn tất thông tin.', verification:verificationFor(user.id)});
  });
  app.post('/api/auth/loan-quote', (req, res) => {
    const user = currentUser(req);
    if (!user) return res.status(401).json({ message: 'Vui lòng đăng nhập để tiếp tục.' });
    if (!verificationFor(user.id).complete) return res.status(403).json({ code: 'VERIFICATION_REQUIRED', message: 'Vui lòng hoàn tất cả 4 mục xác minh trước khi thao tác đăng ký vay.' });
    const { amount, months } = req.body || {};
    if (!Number.isSafeInteger(amount) || amount < 50000000 || amount > 1000000000 || amount % 1000000 !== 0 || ![6,12,24,36,48].includes(months)) {
      return res.status(400).json({ message: 'Số tiền hoặc kỳ hạn chưa hợp lệ.' });
    }
    const monthlyInterest = amount * 0.005;
    res.json({ quote: { amount, months, monthlyRate: 0.005, monthlyInterest, monthlyPayment: Math.round(amount / months + monthlyInterest) }, estimateOnly: true });
  });
  app.post('/api/auth/logout', (req, res) => {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hash(tokenFrom(req)));
    res.clearCookie(COOKIE, { httpOnly: true, secure: production, sameSite: 'lax', path: '/api' });
    res.status(204).end();
  });
  app.use('/api', (_req, res) => res.status(404).json({ message: 'Không tìm thấy chức năng.' }));
  app.use((error, _req, res, _next) => {
    if(error.status===400||error.status===503)return res.status(error.status).json({message:error.message});
    if (error.type === 'entity.too.large') return res.status(413).json({ message: 'Dữ liệu quá lớn.' });
    if (error.type === 'entity.parse.failed') return res.status(400).json({ message: 'Dữ liệu không hợp lệ.' });
    // Do not log submitted credentials or return internal details.
    console.error('API failure:', error.code || error.name);
    res.status(500).json({ message: 'Có lỗi hệ thống. Vui lòng thử lại sau.' });
  });
  return { app, close: () => db.close() };
}
