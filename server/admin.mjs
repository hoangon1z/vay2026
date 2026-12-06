import {sanitizeImage,sanitizeProfile} from './images.mjs';
import {auditKey,createAudit} from './audit.mjs';
import {can,permissionFor,sensitiveAction,newTotpSecret,verifyTotp,rolePermissions} from './security.mjs';
import { exportXlsx } from './export-xlsx.mjs';
import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { randomInt,randomBytes,createHash,scrypt as scryptCallback,timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { zipSync,strToU8 } from 'fflate';
import { setupAdminSchema } from './admin-schema.mjs';
import { validateProfile,validateProfileDraft,validImage } from './profile-validation.mjs';
const scrypt=promisify(scryptCallback),digest=value=>createHash('sha256').update(value).digest('hex'),id=()=>randomBytes(16).toString('hex');
const now=()=>new Date().toISOString();
const text=(value,max=500)=>typeof value==='string'&&value.trim().length>0&&value.length<=max;
const money=value=>Number.isSafeInteger(value)&&value>=0&&value<=1000000000000;
export function mountAdmin(app,{db,encrypt,decrypt,notify,production,mfaAvailable=true,requireMfa=production,requireStepUp=production,dbPath,auditKeyFile}){
 const {auditMigration}=setupAdminSchema(db);
 for(const row of db.prepare("SELECT p.user_id,p.payload FROM profile_submissions p LEFT JOIN customer_names n ON n.user_id=p.user_id WHERE p.kind='image' AND n.user_id IS NULL").all()){
   db.prepare('INSERT INTO customer_names VALUES(?,?)').run(row.user_id,encrypt({name:decrypt(row.payload).fullName||''}));
 }
 const router=express.Router();
 const cookieName='admin_session';
 const cookieOptions={httpOnly:true,secure:production,sameSite:'strict',path:'/api/admin'};
 const token=req=>(req.headers.cookie||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(cookieName+'='))?.slice(cookieName.length+1)||'';
 const current=req=>db.prepare('SELECT a.id,a.username,a.role,a.mfa_secret IS NOT NULL AS mfaEnabled,s.mfa_verified,s.reauth_until,s.last_active FROM admin_users a JOIN admin_sessions s ON s.admin_id=a.id WHERE s.token_hash=? AND s.expires_at>? AND s.last_active>?').get(digest(token(req)),Date.now(),Date.now()-30*60*1000);
 const publicAdmin=admin=>({id:admin.id,username:admin.username,role:admin.role,stepUpRequired:requireStepUp,mfaAvailable,mfaEnabled:mfaAvailable&&!!admin.mfaEnabled,permissions:rolePermissions[admin.role]||[],requiresMfa:mfaAvailable&&requireMfa&&!admin.mfaEnabled});
 function consumeFactor(adminId,code){
   const row=db.prepare('SELECT mfa_secret,last_totp_counter FROM admin_users WHERE id=?').get(adminId);
   if(!row?.mfa_secret)return false;
   const secret=decrypt(row.mfa_secret).secret;
   const counter=verifyTotp(secret,code,{lastCounter:row.last_totp_counter});
   if(counter!==null)return db.prepare('UPDATE admin_users SET last_totp_counter=? WHERE id=? AND last_totp_counter<?').run(counter,adminId,counter).changes===1;
   if(typeof code!=='string'||!/^[a-f0-9]{32}$/i.test(code))return false;
   return db.prepare('UPDATE admin_recovery_codes SET used_at=? WHERE admin_id=? AND code_hash=? AND used_at IS NULL').run(Date.now(),adminId,digest(code.toLowerCase())).changes===1;
 }

 const audit=createAudit(db,auditKey(db,dbPath,{production,keyFile:auditKeyFile}),{allowLegacy:auditMigration});
 function atomic(fn){db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(error){db.exec('ROLLBACK');throw error;}}
 function fail(message,status=400){const error=new Error(message);error.status=status;throw error;}
 function userById(userId){const user=db.prepare('SELECT id,phone,created_at FROM users WHERE id=?').get(userId);if(!user)fail('Không tìm thấy khách hàng.',404);return user;}
 function profilesFor(userId){return Object.fromEntries(db.prepare('SELECT kind,payload,updated_at FROM profile_submissions WHERE user_id=?').all(userId).map(row=>[row.kind,{data:decrypt(row.payload),updatedAt:row.updated_at}]));}
 function customer(user){const name=db.prepare("SELECT payload FROM customer_names WHERE user_id=?").get(user.id);const wallet=db.prepare('SELECT balance,credit_score FROM wallet_accounts WHERE user_id=?').get(user.id);const loans=db.prepare("SELECT COUNT(*) AS count,COALESCE(SUM(CASE WHEN status IN ('approved','active','disbursed','paid') THEN amount ELSE 0 END),0) AS total FROM wallet_loans WHERE user_id=?").get(user.id);const review=db.prepare('SELECT rating,comment FROM customer_reviews WHERE user_id=?').get(user.id);return {id:user.id,phone:user.phone,createdAt:user.created_at,name:name?decrypt(name.payload).name:'',balance:wallet?.balance??0,creditScore:wallet?.credit_score??null,loanCount:loans.count,approvedTotal:loans.total,rating:review?.rating??'none',comment:review?.comment??''};}
 function page(req,rows){const currentPage=Math.max(1,Number.parseInt(req.query.page)||1);return {records:rows.slice((currentPage-1)*25,currentPage*25),total:rows.length,page:currentPage,pageSize:25};}
 const matches=(row,query)=>!query||Object.values(row).some(value=>typeof value==='string'&&value.toLocaleLowerCase('vi').includes(query.toLocaleLowerCase('vi')));
 router.post('/login',rateLimit({windowMs:15*60*1000,limit:10,message:{message:'Vui lòng thử lại sau 15 phút.'}}),express.json({limit:'8kb'}),async(req,res)=>{
  const {username,password,code}=req.body||{};
  if(!text(username,64)||!text(password,128))return res.status(401).json({message:'Thông tin đăng nhập chưa đúng.'});
  const admin=db.prepare('SELECT * FROM admin_users WHERE username=?').get(username);
  const derived=await scrypt(password,admin?.salt||'admin-login-dummy',64);
  if(!timingSafeEqual(derived,admin?Buffer.from(admin.password_hash,'hex'):Buffer.alloc(64))||!admin)return res.status(401).json({message:'Thông tin đăng nhập chưa đúng.'});
  if(mfaAvailable&&admin.mfa_secret&&!code)return res.json({mfaRequired:true});
  const session=randomBytes(32).toString('base64url');
  const accepted=atomic(()=>{
    if(mfaAvailable&&admin.mfa_secret&&!consumeFactor(admin.id,code))return false;
    db.prepare('DELETE FROM admin_sessions WHERE expires_at<=? OR token_hash=?').run(Date.now(),digest(token(req)));
    db.prepare('INSERT INTO admin_sessions(token_hash,admin_id,expires_at,mfa_verified,last_active) VALUES(?,?,?,?,?)').run(digest(session),admin.id,Date.now()+8*60*60*1000,mfaAvailable&&admin.mfa_secret?1:0,Date.now());audit(admin,'admin.login',admin.id);return true;
  });
  if(!accepted)return res.status(401).json({message:'Mã xác thực không hợp lệ, đã dùng hoặc hết hạn.'});
  res.cookie(cookieName,session,{...cookieOptions,maxAge:8*60*60*1000});res.json({admin:publicAdmin({...admin,mfaEnabled:!!admin.mfa_secret})});
 });
 router.use((req,res,next)=>{
  const admin=current(req);if(!admin)return res.status(401).json({message:'Vui lòng đăng nhập quản trị viên.'});
  if(mfaAvailable&&admin.mfaEnabled&&!admin.mfa_verified)return res.status(401).json({message:'Vui lòng đăng nhập lại với xác thực hai lớp.'});
  req.admin=admin;
  if(Date.now()-admin.last_active>60000)db.prepare('UPDATE admin_sessions SET last_active=? WHERE token_hash=?').run(Date.now(),digest(token(req)));
  const permission=permissionFor(req.method,req.path);
  if(permission&&mfaAvailable&&requireMfa&&!admin.mfaEnabled)return res.status(403).json({code:'MFA_SETUP_REQUIRED',message:'Cần bật xác thực hai lớp trong mục Bảo mật quản trị.'});
  if(permission&&!can(admin.role,permission))return res.status(403).json({code:'FORBIDDEN',message:'Vai trò hiện tại không có quyền thực hiện thao tác này.'});
  if(requireStepUp&&sensitiveAction(req.method,req.path)&&admin.reauth_until<Date.now())return res.status(403).json({code:'STEP_UP_REQUIRED',message:'Vui lòng xác nhận lại danh tính trong mục Bảo mật quản trị. Xác nhận có hiệu lực 5 phút.'});
  next();
 });
 router.use((req,res,next)=>express.json({limit:req.method==='POST'&&(req.path==='/banners'||/^\/withdrawals\/[^/]+\/decision$/.test(req.path)||/^\/customers\/[^/]+\/(profile\/|edit$)/.test(req.path))?'14mb':'16kb',strict:true})(req,res,next));
 router.get('/me',(req,res)=>res.json({admin:publicAdmin(req.admin)}));
 router.post('/logout',(req,res)=>{db.prepare('DELETE FROM admin_sessions WHERE token_hash=?').run(digest(token(req)));res.clearCookie(cookieName,cookieOptions);res.status(204).end();});
 const securityLimit=rateLimit({windowMs:15*60*1000,limit:15,message:{message:'Quá nhiều lần xác thực. Vui lòng thử lại sau 15 phút.'}});
 router.post('/security/reauth',securityLimit,async(req,res)=>{
  const {password,code}=req.body||{};
  if(!text(password,128))fail('Vui lòng nhập mật khẩu.');
  const row=db.prepare('SELECT * FROM admin_users WHERE id=?').get(req.admin.id);
  const derived=await scrypt(password,row.salt,64);
  if(!timingSafeEqual(derived,Buffer.from(row.password_hash,'hex'))||!current(req))fail('Thông tin xác thực không hợp lệ.',401);
  atomic(()=>{if(mfaAvailable&&row.mfa_secret&&!consumeFactor(row.id,code))fail('Mã xác thực không hợp lệ hoặc đã sử dụng.',401);db.prepare('UPDATE admin_sessions SET reauth_until=? WHERE token_hash=?').run(Date.now()+5*60*1000,digest(token(req)));audit(req.admin,'admin.reauth',row.id);});res.json({ok:true});
 });
 router.post('/security/mfa/start',securityLimit,async(req,res)=>{
  if(!mfaAvailable)fail('Xác thực hai lớp đã được tắt trong cấu hình hệ thống.',403);
  if(req.admin.mfaEnabled)fail('Xác thực hai lớp đã được bật.',409);
  const row=db.prepare('SELECT password_hash,salt FROM admin_users WHERE id=?').get(req.admin.id);
  if(!text(req.body.password,128))fail('Vui lòng nhập mật khẩu.');
  const derived=await scrypt(req.body.password,row.salt,64);
  if(!timingSafeEqual(derived,Buffer.from(row.password_hash,'hex'))||!current(req))fail('Mật khẩu chưa đúng.',401);
  const secret=newTotpSecret();db.prepare('INSERT INTO admin_mfa_pending VALUES(?,?,?) ON CONFLICT(admin_id) DO UPDATE SET payload=excluded.payload,expires_at=excluded.expires_at').run(req.admin.id,encrypt({secret,session:digest(token(req))}),Date.now()+10*60*1000);
  res.json({secret,issuer:'Finance Admin',account:req.admin.username});
 });
 router.post('/security/mfa/confirm',securityLimit,(req,res)=>{
  if(!mfaAvailable)fail('Xác thực hai lớp đã được tắt trong cấu hình hệ thống.',403);
  const pending=db.prepare('SELECT * FROM admin_mfa_pending WHERE admin_id=?').get(req.admin.id);
  if(req.admin.mfaEnabled||!pending||pending.expires_at<Date.now())fail('Yêu cầu thiết lập không hợp lệ hoặc đã hết hạn.',409);
  const data=decrypt(pending.payload);if(data.session!==digest(token(req)))fail('Phiên thiết lập không khớp.',403);
  const counter=verifyTotp(data.secret,req.body.code);if(counter===null)fail('Mã xác thực chưa đúng.');
  const recoveryCodes=Array.from({length:8},()=>randomBytes(16).toString('hex'));
  atomic(()=>{db.prepare('UPDATE admin_users SET mfa_secret=?,last_totp_counter=? WHERE id=?').run(encrypt({secret:data.secret}),counter,req.admin.id);db.prepare('DELETE FROM admin_mfa_pending WHERE admin_id=?').run(req.admin.id);db.prepare('DELETE FROM admin_recovery_codes WHERE admin_id=?').run(req.admin.id);for(const code of recoveryCodes)db.prepare('INSERT INTO admin_recovery_codes VALUES(?,?,NULL)').run(req.admin.id,digest(code));db.prepare('DELETE FROM admin_sessions WHERE admin_id=? AND token_hash<>?').run(req.admin.id,digest(token(req)));db.prepare('UPDATE admin_sessions SET mfa_verified=1,reauth_until=? WHERE token_hash=?').run(Date.now()+5*60*1000,digest(token(req)));audit(req.admin,'admin.mfa-enabled',req.admin.id);});res.json({recoveryCodes});
 });
 router.post('/security/password',securityLimit,async(req,res)=>{
  const {password,newPassword,confirmPassword,code}=req.body||{};
  if(!text(password,128)||typeof newPassword!=='string'||newPassword.length<12||newPassword.length>128||newPassword!==confirmPassword||password===newPassword)fail('Mật khẩu mới cần 12–128 ký tự, khác mật khẩu cũ và khớp xác nhận.');
  const row=db.prepare('SELECT * FROM admin_users WHERE id=?').get(req.admin.id);const old=await scrypt(password,row.salt,64);
  if(!timingSafeEqual(old,Buffer.from(row.password_hash,'hex'))||!current(req))fail('Thông tin xác thực không hợp lệ.',401);
  const salt=randomBytes(16).toString('hex'),next=await scrypt(newPassword,salt,64);
  atomic(()=>{if(mfaAvailable&&row.mfa_secret&&!consumeFactor(row.id,code))fail('Mã xác thực không hợp lệ hoặc đã dùng.',401);const result=db.prepare('UPDATE admin_users SET password_hash=?,salt=? WHERE id=? AND password_hash=?').run(next.toString('hex'),salt,row.id,row.password_hash);if(!result.changes)fail('Mật khẩu đã thay đổi. Vui lòng đăng nhập lại.',409);db.prepare('DELETE FROM admin_sessions WHERE admin_id=?').run(row.id);audit(req.admin,'admin.password-changed',row.id);});res.clearCookie(cookieName,cookieOptions);res.status(204).end();
 });
 router.get('/overview',(_req,res)=>{
  const counts=db.prepare("SELECT COUNT(*) AS loans,COALESCE(SUM(status='pending'),0) AS pending,COALESCE(SUM(status IN ('approved','disbursed','active','paid')),0) AS approved FROM wallet_loans").get();
  const reviews=db.prepare("SELECT COALESCE(SUM(rating='good'),0) AS good,COALESCE(SUM(rating='bad'),0) AS bad FROM customer_reviews").get();
  res.json({...counts,good:reviews.good,bad:reviews.bad,customers:db.prepare('SELECT COUNT(*) AS n FROM users').get().n,notifications:db.prepare('SELECT COUNT(*) AS n FROM notifications').get().n,payments:db.prepare('SELECT COUNT(DISTINCT loan_id) AS n FROM loan_installments').get().n,withdrawals:db.prepare("SELECT COUNT(*) AS n FROM withdrawal_requests WHERE status='pending'").get().n,banners:db.prepare('SELECT COUNT(*) AS n FROM banners WHERE enabled=1').get().n,activeSessions:db.prepare('SELECT COUNT(DISTINCT user_id) AS n FROM sessions WHERE expires_at>?').get(Date.now()).n});
 });
 router.get('/customers',(req,res)=>{
  const rows=db.prepare('SELECT id,phone,created_at FROM users ORDER BY created_at DESC,id').all().map(customer).filter(row=>matches({phone:row.phone,name:row.name},String(req.query.search||''))&&(!req.query.rating||req.query.rating==='all'||row.rating===req.query.rating));res.json(page(req,rows));
 });
 router.get('/customers/:id',(req,res)=>{const user=userById(req.params.id);audit(req.admin,'customer.view',user.id);res.json({customer:customer(user),canViewDocuments:can(req.admin.role,'documents.read'),profiles:can(req.admin.role,'documents.read')?profilesFor(user.id):{},verification:db.prepare('SELECT * FROM verification_status WHERE user_id=?').get(user.id)||{},canResetPassword:can(req.admin.role,'customers.password'),loans:can(req.admin.role,'loans.read')?loanRows().filter(row=>row.userId===user.id):[]});});
 router.post('/customers/:id/withdrawal-pin',(req,res)=>{
  const user=userById(req.params.id);
  const pin=atomic(()=>{
   const row=db.prepare('SELECT payload FROM withdrawal_pins WHERE user_id=?').get(user.id);
   let value=row?decrypt(row.payload):String(randomInt(1000000)).padStart(6,'0');
   const rotate=req.body?.rotate===true;
   if(row&&rotate){
    if(req.body.expectedPin!==value)fail('Mã đã thay đổi. Vui lòng mở lại hồ sơ.',409);
    value=String((Number(value)+randomInt(1,1000000))%1000000).padStart(6,'0');
    db.prepare('UPDATE withdrawal_pins SET payload=? WHERE user_id=?').run(encrypt(value),user.id);
   }
   if(!row)db.prepare('INSERT INTO withdrawal_pins VALUES(?,?)').run(user.id,encrypt(value));
   audit(req.admin,rotate?'withdrawal.pin-rotate':'withdrawal.pin-view',user.id,{});
   return value;
  });res.json({pin});
 });
 router.post('/customers/:id/login-password',(req,res)=>{
  const user=userById(req.params.id);
  const password=atomic(()=>{
   const row=db.prepare('SELECT payload FROM customer_passwords WHERE user_id=?').get(user.id);
   audit(req.admin,'customer.password-view',user.id,{available:!!row});
   return row?decrypt(row.payload).password:null;
  });res.json({password});
 });
 router.post('/customers/:id/edit',async(req,res)=>{
  const user=userById(req.params.id),{phone,newPassword='',profiles,expectedPhone,expectedUpdatedAt}=req.body||{};
  if(typeof phone!=='string'||!/^0[35789]\d{8}$/.test(phone)||typeof newPassword!=='string'||(newPassword&&(newPassword.length<6||newPassword.length>128)))fail('Số điện thoại hoặc mật khẩu mới chưa hợp lệ. Mật khẩu mới cần 6–128 ký tự.');
  if(newPassword&&!can(req.admin.role,'customers.password'))fail('Vai trò hiện tại không có quyền đổi mật khẩu khách hàng.',403);
  if(!profiles||typeof profiles!=='object'||Array.isArray(profiles)||!expectedUpdatedAt||typeof expectedUpdatedAt!=='object')fail('Thông tin chỉnh sửa chưa hợp lệ.');
  if(!can(req.admin.role,'documents.read')&&Object.keys(profiles).length)fail('Vai trò hiện tại không có quyền sửa hồ sơ định danh.',403);
  const saved=profilesFor(user.id),changes=[];
  for(const [kind,body]of Object.entries(profiles)){
   const data=validateProfileDraft(kind,body);if(!data)fail('Thông tin '+kind+' chưa hợp lệ.');
   if(JSON.stringify(data)===JSON.stringify(validateProfileDraft(kind,saved[kind]?.data||{})))continue;
   if((saved[kind]?.updatedAt??null)!==expectedUpdatedAt[kind])fail('Hồ sơ đã thay đổi. Vui lòng tải lại.',409);
   for(const key of kind==='image'?['front','back','selfie']:kind==='signature'?['signature']:[])if(data[key]&&data[key]!==saved[kind]?.data[key])data[key]=await sanitizeImage(data[key],{signature:key==='signature'});
   changes.push({kind,data});
  }
  const salt=newPassword?randomBytes(16).toString('hex'):null,passwordHash=newPassword?(await scrypt(newPassword,salt,64)).toString('hex'):null;
  if(!current(req))fail('Phiên đăng nhập đã hết hạn.',401);
  atomic(()=>{
   const latest=userById(user.id);if(latest.phone!==expectedPhone)fail('Số điện thoại đã thay đổi. Vui lòng tải lại.',409);
   if(db.prepare('SELECT id FROM users WHERE phone=? AND id<>?').get(phone,user.id))fail('Số điện thoại đã được sử dụng.',409);
   for(const {kind}of changes){const row=db.prepare('SELECT updated_at FROM profile_submissions WHERE user_id=? AND kind=?').get(user.id,kind);if((row?.updated_at??null)!==expectedUpdatedAt[kind])fail('Hồ sơ đã thay đổi. Vui lòng tải lại.',409);}
   db.prepare('UPDATE users SET phone=? WHERE id=?').run(phone,user.id);
   if(passwordHash){
    db.prepare('UPDATE users SET password_hash=?,salt=? WHERE id=?').run(passwordHash,salt,user.id);
    db.prepare('INSERT INTO customer_passwords(user_id,payload) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload').run(user.id,encrypt({password:newPassword}));
   }
   if(phone!==latest.phone||passwordHash)db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
   for(const {kind,data}of changes){
    db.prepare('INSERT INTO profile_submissions VALUES(?,?,?,?) ON CONFLICT(user_id,kind) DO UPDATE SET payload=excluded.payload,updated_at=MAX(profile_submissions.updated_at+1,excluded.updated_at)').run(user.id,kind,encrypt(data),Date.now());
    db.prepare('INSERT OR IGNORE INTO verification_status(user_id) VALUES(?)').run(user.id);
    db.prepare('UPDATE verification_status SET '+kind+'_verified=? WHERE user_id=?').run(validateProfile(kind,data)?1:0,user.id);
    if(kind==='image')db.prepare('INSERT INTO customer_names VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload').run(user.id,encrypt({name:data.fullName||''}));
   }
   if(changes.length||phone!==latest.phone||passwordHash){audit(req.admin,'customer.edit-all',user.id,{sections:changes.map(row=>row.kind),phoneChanged:phone!==latest.phone,passwordChanged:!!passwordHash});notify(user.id,'Thông tin hồ sơ được cập nhật','Quản trị viên đã cập nhật thông tin tài khoản. Vui lòng kiểm tra trong mục Thông tin.');}
   if(passwordHash)notify(user.id,'Mật khẩu đã được thay đổi','Quản trị viên đã đặt mật khẩu đăng nhập mới. Các phiên đăng nhập cũ đã kết thúc.');
  });res.json({ok:true});
 });
 router.post('/customers/:id/phone',(req,res)=>{
  const user=userById(req.params.id);const {phone,expectedPhone}=req.body||{};
  if(typeof phone!=='string'||!/^0[35789]\d{8}$/.test(phone))fail('Số điện thoại chưa hợp lệ.');
  if(expectedPhone!==user.phone)fail('Thông tin đã thay đổi. Vui lòng tải lại.',409);
  if(db.prepare('SELECT id FROM users WHERE phone=? AND id<>?').get(phone,user.id))fail('Số điện thoại đã được sử dụng.',409);
  atomic(()=>{db.prepare('UPDATE users SET phone=? WHERE id=?').run(phone,user.id);db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);audit(req.admin,'customer.phone',user.id,{});notify(user.id,'Cập nhật số điện thoại','Số điện thoại đăng nhập được quản trị viên cập nhật. Các phiên cũ đã kết thúc.');});res.json({ok:true});
 });
 router.post('/customers/:id/profile/:kind',async(req,res)=>{
  const user=userById(req.params.id),kind=req.params.kind;
  const existing=db.prepare('SELECT payload,updated_at FROM profile_submissions WHERE user_id=? AND kind=?').get(user.id,kind);
  if((existing?.updated_at??null)!==req.body.expectedUpdatedAt)fail('Hồ sơ đã thay đổi. Hãy tải lại trước khi lưu.',409);
  let data=validateProfile(kind,{...(existing?decrypt(existing.payload):{}),...req.body.data});
  if(!data)fail('Thông tin hồ sơ chưa hợp lệ hoặc chưa đầy đủ.');
  data=await sanitizeProfile(kind,data);
  if(!current(req))fail('Phiên đăng nhập đã hết hạn.',401);
  const latest=db.prepare('SELECT updated_at FROM profile_submissions WHERE user_id=? AND kind=?').get(user.id,kind);if((latest?.updated_at??null)!==req.body.expectedUpdatedAt)fail('Hồ sơ đã thay đổi trong khi xử lý ảnh.',409);
  atomic(()=>{db.prepare('INSERT INTO profile_submissions VALUES(?,?,?,?) ON CONFLICT(user_id,kind) DO UPDATE SET payload=excluded.payload,updated_at=MAX(profile_submissions.updated_at+1,excluded.updated_at)').run(user.id,kind,encrypt(data),Date.now());
   if(kind==='image')db.prepare('INSERT INTO customer_names VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET payload=excluded.payload').run(user.id,encrypt({name:data.fullName}));
   db.prepare('INSERT OR IGNORE INTO verification_status(user_id) VALUES(?)').run(user.id);
   const field={image:'image_verified',personal:'personal_verified',bank:'bank_verified',signature:'signature_verified'}[kind];
   db.prepare('UPDATE verification_status SET '+field+'=1 WHERE user_id=?').run(user.id);
   audit(req.admin,'customer.edit',user.id,{kind});notify(user.id,'Thông tin hồ sơ được cập nhật','Quản trị viên đã cập nhật thông tin '+({image:'giấy tờ',personal:'cá nhân',bank:'ngân hàng',signature:'chữ ký'}[kind])+'. Vui lòng kiểm tra lại trong mục Thông tin.');});res.json({ok:true});
 });
 router.post('/customers/:id/verification',(req,res)=>{
  const user=userById(req.params.id),{kind,verified}=req.body||{};
  const field={image:'image_verified',personal:'personal_verified',bank:'bank_verified',signature:'signature_verified'}[kind];
  const row=db.prepare('SELECT payload FROM profile_submissions WHERE user_id=? AND kind=?').get(user.id,kind||'');
  if(!field||typeof verified!=='boolean'||!row||!validateProfile(kind,decrypt(row.payload)))fail('Cần hồ sơ hợp lệ.');
  atomic(()=>{db.prepare('INSERT OR IGNORE INTO verification_status(user_id) VALUES(?)').run(user.id);db.prepare('UPDATE verification_status SET '+field+'=? WHERE user_id=?').run(verified?1:0,user.id);audit(req.admin,'customer.verification',user.id,{kind,verified});notify(user.id,'Cập nhật xác minh hồ sơ','Mục '+({image:'giấy tờ',personal:'cá nhân',bank:'ngân hàng',signature:'chữ ký'}[kind])+(verified?' đã được xác minh.':' cần kiểm tra lại.'));});res.json({ok:true});
 });
 router.post('/customers/:id/update-request',(req,res)=>{
  const user=userById(req.params.id);if(!text(req.body.message,2000))fail('Vui lòng nhập nội dung yêu cầu.');
  atomic(()=>{notify(user.id,'Yêu cầu cập nhật thông tin',req.body.message.trim());audit(req.admin,'customer.update-request',user.id);});res.json({ok:true});
 });
 router.post('/customers/:id/review',(req,res)=>{
  const user=userById(req.params.id);const {rating,comment}=req.body||{};
  if(!['good','bad','none'].includes(rating)||typeof comment!=='string'||comment.length>2000)fail('Đánh giá chưa hợp lệ.');
  atomic(()=>{db.prepare('INSERT INTO customer_reviews VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET rating=excluded.rating,comment=excluded.comment').run(user.id,rating,comment.trim());audit(req.admin,'customer.review',user.id,{rating});});res.json({ok:true});
 });
 router.post('/customers/:id/delete',(req,res)=>{
  const user=userById(req.params.id);
  if(req.body.confirmPhone!==user.phone)fail('Cần nhập đúng số điện thoại.');
  const financial=db.prepare('SELECT (SELECT COUNT(*) FROM wallet_loans WHERE user_id=?) + (SELECT COUNT(*) FROM wallet_ledger WHERE user_id=?) + (SELECT COUNT(*) FROM withdrawal_requests WHERE user_id=?) AS count').get(user.id,user.id,user.id);
  const balance=db.prepare('SELECT balance FROM wallet_accounts WHERE user_id=?').get(user.id)?.balance??0;
  if(financial.count||balance)fail('Tài khoản có dữ liệu tài chính. Không thể xóa trực tiếp; cần đối soát và xử lý lưu trữ hồ sơ trước.',409);
  atomic(()=>{audit(req.admin,'customer.delete',user.id,{});db.prepare('DELETE FROM users WHERE id=?').run(user.id);});res.json({ok:true});
 });
 router.post('/customers-export',(req,res)=>{
  const ids=req.body.ids;
  if(!Array.isArray(ids)||!ids.length||ids.length>25||!ids.every(value=>typeof value==='string'))fail('Chọn từ 1 đến 25 khách hàng để xuất.');
  const users=[...new Set(ids)].map(userById);audit(req.admin,'customer.export','batch',{count:users.length,format:req.body.format});
  if(req.body.format==='zip'){
   if(users.length>5)fail('Mỗi tệp ZIP tối đa 5 khách hàng để giới hạn dung lượng.');
   const files={};
   for(const user of users){const profiles=profilesFor(user.id);const plain={customer:customer(user),profiles:{}};
    for(const [kind,value]of Object.entries(profiles)){plain.profiles[kind]={...value.data};for(const key of ['front','back','selfie','signature']){const image=value.data[key];if(image){const match=/^data:image\/(png|jpeg|webp);base64,(.*)$/.exec(image);if(match)files[user.id+'/'+key+'.'+match[1]]=new Uint8Array(Buffer.from(match[2],'base64'));plain.profiles[kind][key]='[Tệp ảnh đính kèm]';}}}
    files[user.id+'/profile.json']=strToU8(JSON.stringify(plain,null,2));}
   const zip=zipSync(files,{level:0});res.set({'Content-Type':'application/zip','Content-Disposition':'attachment; filename="customers.zip"'});return res.send(Buffer.from(zip));
  }
  if(!['csv','xlsx'].includes(req.body.format))fail('Định dạng xuất không hợp lệ.');
  const escape=value=>'"'+String(/^[=+@\-\t\r]/.test(String(value))?"'"+value:value).replaceAll('"','""')+'"';
  const rows=[['Số điện thoại','Họ tên','Số CMND / CCCD','Địa chỉ','Email','Ngân hàng','Số tài khoản','Chủ tài khoản'],...users.map(user=>{const p=profilesFor(user.id);return [user.phone,p.image?.data.fullName||'',p.image?.data.document||'',p.personal?.data.address||'',p.personal?.data.email||'',p.bank?.data.bank||'',p.bank?.data.account||'',p.bank?.data.holder||''];})];
  if(req.body.format==='xlsx'){res.set({'Content-Type':'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','Content-Disposition':'attachment; filename="customers.xlsx"'});return res.send(exportXlsx(rows));}
  res.set({'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="customers.csv"'});res.send('\uFEFF'+rows.map(row=>row.map(escape).join(',')).join('\r\n'));
 });
 router.get('/notifications',(req,res)=>{const rows=db.prepare('SELECT n.id,n.user_id AS userId,u.phone,n.title,n.message,n.created_at AS createdAt,n.read_at AS readAt FROM notifications n JOIN users u ON u.id=n.user_id ORDER BY n.created_at DESC,n.id').all().filter(row=>matches({phone:row.phone,title:row.title},String(req.query.search||''))&&(!req.query.status||req.query.status==='all'||(req.query.status==='read'?!!row.readAt:!row.readAt)));res.json(page(req,rows));});
 router.post('/notifications',(req,res)=>{const user=db.prepare('SELECT id FROM users WHERE phone=?').get(req.body.phone||'');if(!user)fail('Không tìm thấy số điện thoại.',404);if(!text(req.body.title,150)||!text(req.body.message,2000))fail('Tiêu đề hoặc nội dung chưa hợp lệ.');atomic(()=>{notify(user.id,req.body.title.trim(),req.body.message.trim());audit(req.admin,'notification.send',user.id);});res.json({ok:true});});
 router.get('/wallets',(req,res)=>{const rows=db.prepare('SELECT id,phone,created_at FROM users ORDER BY created_at DESC').all().map(customer).filter(row=>matches({phone:row.phone,name:row.name},String(req.query.search||'')));res.json(page(req,rows));});
 router.post('/wallets/:id',(req,res)=>{
  const user=userById(req.params.id);const {field,operation,amount,expectedValue,operationKey}=req.body||{};
  if(!['balance','creditScore'].includes(field)||!['add','subtract','set'].includes(operation)||!money(amount)||!text(operationKey,100))fail('Thông tin điều chỉnh chưa hợp lệ.');
  const result=atomic(()=>{
   if(db.prepare("SELECT id FROM admin_audit WHERE action='wallet.adjust' AND json_extract(metadata,'$.operationKey')=?").get(operationKey))fail('Yêu cầu đã được xử lý.',409);
   const existing=db.prepare('SELECT balance,credit_score FROM wallet_accounts WHERE user_id=?').get(user.id);
   const previous=field==='balance'?(existing?.balance??0):(existing?.credit_score??null);
   if(previous!==expectedValue)fail('Giá trị đã thay đổi. Vui lòng tải lại.',409);
   const next=operation==='set'?amount:(previous??0)+(operation==='add'?amount:-amount);
   if(!money(next)||(field==='creditScore'&&next>1000))fail('Số dư không thể âm; điểm tín dụng từ 0 đến 1000.');
   db.prepare('INSERT OR IGNORE INTO wallet_accounts(user_id) VALUES(?)').run(user.id);
   db.prepare('UPDATE wallet_accounts SET '+(field==='balance'?'balance':'credit_score')+'=? WHERE user_id=?').run(next,user.id);
   if(field==='balance')db.prepare('INSERT INTO wallet_ledger VALUES(?,?,?,?,?,?,?)').run(id(),user.id,next-(previous??0),next,'Quản trị viên điều chỉnh số dư',now(),operationKey);
   audit(req.admin,'wallet.adjust',user.id,{field,previous,next,operationKey});
   return {value:next};
  });res.json(result);
 });
 function loanRows(){return db.prepare(`SELECT l.id,l.user_id AS userId,u.phone,l.amount,l.status,l.created_at AS createdAt,l.months,l.monthly_rate AS monthlyRate,
   (SELECT COUNT(*) FROM loan_installments WHERE loan_id=l.id) AS installmentCount,
   COALESCE((SELECT SUM(amount) FROM loan_installments WHERE loan_id=l.id),0) AS totalScheduled,
   COALESCE((SELECT SUM(p.amount) FROM loan_payments p JOIN loan_installments i ON i.id=p.installment_id WHERE i.loan_id=l.id),0) AS paid,
   (SELECT MIN(i.due_date) FROM loan_installments i WHERE i.loan_id=l.id AND i.amount>COALESCE((SELECT SUM(p.amount) FROM loan_payments p WHERE p.installment_id=i.id),0)) AS nextDue
   FROM wallet_loans l JOIN users u ON u.id=l.user_id ORDER BY l.created_at DESC,l.id`).all().map(row=>({...row,paymentState:!row.nextDue?'paid':row.nextDue<new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Ho_Chi_Minh',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date())?'overdue':'upcoming'}));}
 router.get('/loans',(req,res)=>res.json(page(req,loanRows().filter(row=>matches({phone:row.phone,id:row.id},String(req.query.search||''))&&(!req.query.status||req.query.status==='all'||row.status===req.query.status||(req.query.status==='approved'&&row.status==='active'))))));
 router.post('/loans/:id/decision',(req,res)=>{
  const loan=db.prepare('SELECT * FROM wallet_loans WHERE id=?').get(req.params.id);if(!loan)fail('Không tìm thấy đơn vay.',404);
  if(!['approved','rejected'].includes(req.body.status))fail('Cần trạng thái.');
  let message;
  atomic(()=>{const result=db.prepare("UPDATE wallet_loans SET status=? WHERE id=? AND status='pending'").run(req.body.status,loan.id);if(!result.changes)fail('Đơn vay không còn ở trạng thái chờ duyệt.',409);audit(req.admin,'loan.decision',loan.id,{status:req.body.status});const approved=req.body.status==='approved';
   const term=loan.months?` (${loan.months} tháng)`:'';
   if(!approved){
    if(!text(req.body.reason,2000))fail('Vui lòng nhập lý do từ chối (tối đa 2000 ký tự).');
    notify(loan.user_id,'❌ Khoản vay bị từ chối',`📱 ${userById(loan.user_id).phone}\nKhoản vay ${loan.amount.toLocaleString('vi-VN')} VND${term} đã bị từ chối.\nLý do: ${req.body.reason.trim()}\n📄 Mã HĐ: ${loan.id}`);
    return;
   }
   if(!can(req.admin.role,'loans.fund'))fail('Cần quyền cấp tiền vào ví để duyệt khoản vay.',403);
   const today=new Date(new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Ho_Chi_Minh'}).format(new Date())+'T00:00:00Z');
   const first=new Date(Date.UTC(today.getUTCFullYear(),today.getUTCMonth()+2,0));
   first.setUTCDate(Math.min(today.getUTCDate(),first.getUTCDate()));
   fundLoan(req.admin,{...loan,status:'approved'},first,'approval:'+loan.id);
   const previous=db.prepare('SELECT credit_score FROM wallet_accounts WHERE user_id=?').get(loan.user_id).credit_score??0;
   const next=Math.min(1000,previous+500);
   db.prepare('UPDATE wallet_accounts SET credit_score=? WHERE user_id=?').run(next,loan.user_id);
   audit(req.admin,'loan.approval-score',loan.id,{previous,next});
   message=`Tiền đã được chuyển vào ví khách hàng. +${next-previous} điểm tín dụng đã được tự động cộng.`;
   notify(loan.user_id,'✅ Đã duyệt khoản vay thành công!',message+'\n📄 Mã HĐ: '+loan.id);
  });res.json({ok:true,message:message?'✅ Đã duyệt khoản vay thành công! '+message:'Đã từ chối đơn vay.'});
 });
 router.post('/loans/:id/edit',(req,res)=>{
  const loan=db.prepare('SELECT * FROM wallet_loans WHERE id=?').get(req.params.id);if(!loan)fail('Không tìm thấy đơn vay.',404);
  const {amount,months}=req.body||{};
  if(!Number.isSafeInteger(amount)||amount<50000000||amount>1000000000||amount%1000000||![6,12,24,36,48].includes(months))fail('Số tiền, kỳ hạn chưa hợp lệ.');
  atomic(()=>{
   if(!['pending','approved','active','disbursed'].includes(loan.status))fail('Trạng thái đơn không cho phép chỉnh sửa.',409);
   if(req.body.expectedAmount!==loan.amount||req.body.expectedMonths!==(loan.months??null))fail('Đơn vay đã thay đổi. Vui lòng tải lại.',409);
   if(amount===loan.amount&&months===loan.months)return;
   const first=db.prepare('SELECT due_date FROM loan_installments WHERE loan_id=? ORDER BY installment_number LIMIT 1').get(loan.id);
   if(first||['active','disbursed'].includes(loan.status)){
    if(!first)fail('Thiếu lịch trả góp gốc để cập nhật.',409);
    const revised={...loan,amount,months,monthly_rate:loan.monthly_rate??0.005};
    writeSchedule(revised,new Date(first.due_date+'T00:00:00Z'));
    const conflict=db.prepare('SELECT i.id FROM loan_installments i JOIN loan_payments p ON p.installment_id=i.id WHERE i.loan_id=? GROUP BY i.id HAVING i.installment_number>? OR SUM(p.amount)>i.amount').get(loan.id,months);
    if(conflict)fail('Lịch mới không phù hợp với khoản tiền đã thanh toán.',409);
    db.prepare('DELETE FROM loan_installments WHERE loan_id=? AND installment_number>?').run(loan.id,months);
    const delta=amount-loan.amount;
    if(delta){
     const wallet=db.prepare('SELECT balance FROM wallet_accounts WHERE user_id=?').get(loan.user_id);
     if(!wallet||!money(wallet.balance+delta))fail('Số dư ví không đủ hoặc vượt giới hạn sau điều chỉnh.',409);
     db.prepare('UPDATE wallet_accounts SET balance=balance+? WHERE user_id=?').run(delta,loan.user_id);
     db.prepare('INSERT INTO wallet_ledger VALUES(?,?,?,?,?,?,?)').run(id(),loan.user_id,delta,wallet.balance+delta,'Điều chỉnh khoản vay '+loan.id,now(),'loan-edit:'+id());
    }
   }
   db.prepare('UPDATE wallet_loans SET amount=?,months=?,monthly_rate=COALESCE(monthly_rate,0.005) WHERE id=?').run(amount,months,loan.id);audit(req.admin,'loan.edit',loan.id,{amount,months});notify(loan.user_id,'Điều chỉnh đơn vay',`Hồ sơ ${loan.id} được cập nhật số tiền ${amount.toLocaleString('vi-VN')} VND, kỳ hạn ${months} tháng.`);});res.json({ok:true});
 });
 function writeSchedule(loan,first){
   const base=Math.floor(loan.amount/loan.months),interest=Math.round(loan.amount*loan.monthly_rate);
   for(let index=0;index<loan.months;index++){
    const due=new Date(Date.UTC(first.getUTCFullYear(),first.getUTCMonth()+index,1));
    const lastDay=new Date(Date.UTC(due.getUTCFullYear(),due.getUTCMonth()+1,0)).getUTCDate();due.setUTCDate(Math.min(first.getUTCDate(),lastDay));
    const principal=index===loan.months-1?loan.amount-base*(loan.months-1):base;
    db.prepare('INSERT INTO loan_installments VALUES(?,?,?,?,?) ON CONFLICT(loan_id,installment_number) DO UPDATE SET amount=excluded.amount').run(id(),loan.id,index+1,due.toISOString().slice(0,10),principal+interest);
   }
 }
 function fundLoan(admin,loan,first,reference,consentReference=null){
   const firstDueDate=first.toISOString().slice(0,10);
   if(loan.status!=='approved'||![6,12,24,36,48].includes(loan.months)||!Number.isFinite(loan.monthly_rate)||loan.monthly_rate<0||loan.monthly_rate>0.02)fail('Đơn cần được duyệt, có kỳ hạn và lãi suất hợp lệ.',409);
   const flags=db.prepare('SELECT * FROM verification_status WHERE user_id=?').get(loan.user_id);
   if(!flags||!['image_verified','personal_verified','bank_verified','signature_verified'].every(key=>flags[key]===1))fail('Hồ sơ khách hàng chưa hoàn tất xác minh.',409);
   if(db.prepare('SELECT id FROM loan_installments WHERE loan_id=?').get(loan.id)||db.prepare('SELECT id FROM wallet_ledger WHERE operation_key=?').get('funding:'+reference))fail('Lịch trả hoặc mã nguồn tiền đã được ghi nhận.',409);
   db.prepare('INSERT OR IGNORE INTO wallet_accounts(user_id) VALUES(?)').run(loan.user_id);
   db.prepare('UPDATE wallet_accounts SET balance=balance+? WHERE user_id=?').run(loan.amount,loan.user_id);
   const balance=db.prepare('SELECT balance FROM wallet_accounts WHERE user_id=?').get(loan.user_id).balance;if(!money(balance))fail('Số dư vượt giới hạn.');
   db.prepare('INSERT INTO wallet_ledger VALUES(?,?,?,?,?,?,?)').run(id(),loan.user_id,loan.amount,balance,'Ghi nhận cấp tiền khoản vay',now(),'funding:'+reference);
   writeSchedule(loan,first);
   db.prepare("UPDATE wallet_loans SET status='active',repayment_date=?,consent_reference=? WHERE id=?").run(firstDueDate,consentReference||null,loan.id);
   audit(admin,'loan.funding-recorded',loan.id,{reference,consentReference:consentReference||null,amount:loan.amount,months:loan.months,monthlyRate:loan.monthly_rate});
 }
 router.post('/loans/:id/disbursement',(req,res)=>{
  const {reference,firstDueDate,consentReference}=req.body||{};
  if(production&&!text(consentReference,150))fail('Cần mã tham chiếu hợp đồng/thỏa thuận đã được khách hàng chấp thuận.');
  const first=typeof firstDueDate==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(firstDueDate)?new Date(firstDueDate+'T00:00:00Z'):null;
  if(!text(reference,150)||!first||!Number.isFinite(first.getTime())||first.toISOString().slice(0,10)!==firstDueDate||first.getTime()<Date.now())fail('Cần mã đối soát và ngày đến hạn đầu tiên trong tương lai.');
  atomic(()=>{
   const loan=db.prepare('SELECT * FROM wallet_loans WHERE id=?').get(req.params.id);if(!loan)fail('Không tìm thấy đơn vay.',404);
   fundLoan(req.admin,loan,first,reference,consentReference);
   notify(loan.user_id,'Cập nhật cấp tiền khoản vay',`Hồ sơ ${loan.id} đã ghi nhận cấp ${loan.amount.toLocaleString('vi-VN')} VND vào ví nội bộ. Lịch trả góp đã được phát hành; kỳ đầu ${firstDueDate}.`);
  });res.json({ok:true});
 });
 router.get('/payments',(req,res)=>res.json(page(req,loanRows().filter(row=>row.installmentCount>0&&matches({phone:row.phone,id:row.id},String(req.query.search||''))&&(!req.query.status||req.query.status==='all'||row.paymentState===req.query.status)))));
 router.post('/payments/record',(req,res)=>{
  const {installmentId,amount,reference}=req.body||{};
  if(!money(amount)||!amount||!text(reference,150))fail('Cần số tiền, tham chiếu đối soát.');
  const item=db.prepare('SELECT i.*,l.user_id FROM loan_installments i JOIN wallet_loans l ON l.id=i.loan_id WHERE i.id=?').get(installmentId||'');if(!item)fail('Không tìm thấy kỳ trả góp.',404);
  atomic(()=>{if(db.prepare('SELECT id FROM loan_payments WHERE provider_reference=?').get(reference))fail('Mã giao dịch đã được ghi nhận.',409);const paid=db.prepare('SELECT COALESCE(SUM(amount),0) AS n FROM loan_payments WHERE installment_id=?').get(item.id).n;if(amount>item.amount-paid)fail('Số tiền vượt quá khoản còn phải trả.',409);const paymentId=id();db.prepare('INSERT INTO loan_payments VALUES(?,?,?,?,?)').run(paymentId,item.id,amount,now(),reference);const remaining=db.prepare('SELECT COUNT(*) AS n FROM loan_installments i WHERE loan_id=? AND i.amount>COALESCE((SELECT SUM(amount) FROM loan_payments WHERE installment_id=i.id),0)').get(item.loan_id).n;if(remaining===0)db.prepare("UPDATE wallet_loans SET status='paid' WHERE id=? AND status IN ('active','disbursed')").run(item.loan_id);audit(req.admin,'payment.record',paymentId,{installmentId,amount,reference});notify(item.user_id,'Ghi nhận thanh toán',`Đã ghi nhận thanh toán ${amount.toLocaleString('vi-VN')} VND cho khoản vay ${item.loan_id}. Mã tham chiếu: ${reference}`);});res.json({ok:true});
 });
 router.get('/loans/:id/installments',(req,res)=>res.json({records:db.prepare('SELECT i.*,COALESCE((SELECT SUM(amount) FROM loan_payments WHERE installment_id=i.id),0) AS paid FROM loan_installments i WHERE loan_id=? ORDER BY installment_number').all(req.params.id)}));
 router.get('/withdrawals',(req,res)=>{const rows=db.prepare('SELECT w.id,w.user_id AS userId,u.phone,w.amount,w.status,w.created_at AS createdAt,w.processed_at AS processedAt,w.reference,w.reason FROM withdrawal_requests w JOIN users u ON u.id=w.user_id ORDER BY w.created_at DESC').all().filter(row=>matches({phone:row.phone,id:row.id},String(req.query.search||''))&&(!req.query.status||req.query.status==='all'||row.status===req.query.status));res.json(page(req,rows));});
 router.get('/withdrawals/:id',(req,res)=>{const row=db.prepare('SELECT * FROM withdrawal_requests WHERE id=?').get(req.params.id);if(!row)fail('Không tìm thấy yêu cầu.',404);audit(req.admin,'withdrawal.view',row.id);res.json({...row,bank:decrypt(row.bank_payload),bank_payload:undefined});});
 router.post('/withdrawals/:id/decision',async(req,res)=>{
  const {status,reference=req.params.id}=req.body||{};
  const reason=status==='cancelled' && typeof req.body.reason==='string' ? req.body.reason.trim() : '';
  if(status==='cancelled'&&!reason)fail('Vui lòng nhập lý do hủy.');
  const proof=status==='confirmed' && req.body.proof ? await sanitizeImage(req.body.proof) : null;
  if(proof&&!current(req))fail('Phiên đăng nhập đã hết hạn.',401);
  if(reason.length>2000)fail('Lý do hủy tối đa 2000 ký tự.');
  if(!['confirmed','cancelled'].includes(status)||(status==='confirmed'&&!text(reference,150)))fail('Cần trạng thái và mã chuyển khoản khi xác nhận.');
  atomic(()=>{const row=db.prepare('SELECT * FROM withdrawal_requests WHERE id=?').get(req.params.id);if(!row)fail('Không tìm thấy yêu cầu.',404);if(row.status!=='pending')fail('Yêu cầu đã được xử lý.',409);if(status==='confirmed'&&db.prepare("SELECT id FROM withdrawal_requests WHERE reference=? AND status='confirmed'").get(reference))fail('Mã chuyển khoản đã được sử dụng.',409);
   db.prepare('UPDATE withdrawal_requests SET status=?,processed_at=?,reference=?,reason=? WHERE id=?').run(status,now(),status==='confirmed'?reference:null,reason||null,row.id);
   if(status==='cancelled'){db.prepare('UPDATE wallet_accounts SET balance=balance+? WHERE user_id=?').run(row.amount,row.user_id);const balance=db.prepare('SELECT balance FROM wallet_accounts WHERE user_id=?').get(row.user_id).balance;db.prepare('INSERT INTO wallet_ledger VALUES(?,?,?,?,?,?,?)').run(id(),row.user_id,row.amount,balance,'Hoàn ví khi hủy yêu cầu rút tiền',now(),'withdrawal-refund:'+row.id);}
   audit(req.admin,'withdrawal.'+status,row.id,{reference:reference||null});const amount=row.amount.toLocaleString('vi-VN');
   const balance=db.prepare('SELECT balance FROM wallet_accounts WHERE user_id=?').get(row.user_id).balance.toLocaleString('vi-VN');
   const phone=userById(row.user_id).phone;
   if(status==='confirmed'){
    const notificationId=notify(row.user_id,'✅ Admin đã xác nhận giao dịch!',`Giao dịch rút tiền ${amount} VND của bạn đã được admin xác nhận. Mã giao dịch: ${row.id} Ghi chú: Đã kiểm tra và xác nhận\nMã HĐ: ${row.id}`);
    if(proof)db.prepare('INSERT INTO notification_proofs VALUES(?,?)').run(notificationId,encrypt(proof));
   }else{
    notify(row.user_id,'🔄 Hoàn tiền thành công!',`📱 ${phone}\nGiao dịch rút tiền ${amount} VND của bạn đã bị hủy. Mã giao dịch: ${row.id} Số tiền đã được hoàn trả: ${amount} VND Số dư hiện tại: ${balance} VND${reason?' Lý do: '+reason:''}`);
   }
  });res.json({ok:true});
 });
 router.get('/banners',(_req,res)=>res.json({records:db.prepare('SELECT * FROM banners ORDER BY sort_order,created_at').all(),config:db.prepare('SELECT * FROM banner_config WHERE id=1').get()}));
 router.post('/banners',async(req,res)=>{const {image,title}=req.body||{};if(!validImage(image)||!text(title,150))fail('Banner cần ảnh JPG/PNG/WebP tối đa 3 MB và tiêu đề.');const cleaned=await sanitizeImage(image);if(!current(req))fail('Phiên đăng nhập đã hết hạn.',401);const bannerId=id();atomic(()=>{db.prepare('INSERT INTO banners VALUES(?,?,?,?,?,?)').run(bannerId,cleaned,title,1,db.prepare('SELECT COUNT(*) AS n FROM banners').get().n,now());audit(req.admin,'banner.create',bannerId);});res.json({id:bannerId});});
 router.post('/banners/config',(req,res)=>{const {maxVisible,intervalMs}=req.body||{};if(!Number.isInteger(maxVisible)||maxVisible<1||maxVisible>10||!Number.isInteger(intervalMs)||intervalMs<2000||intervalMs>60000)fail('Số banner 1–10; thời gian 2.000–60.000 ms.');atomic(()=>{db.prepare('UPDATE banner_config SET max_visible=?,interval_ms=? WHERE id=1').run(maxVisible,intervalMs);audit(req.admin,'banner.config','1',{maxVisible,intervalMs});});res.json({ok:true});});
 router.post('/banners/:id',(req,res)=>{const row=db.prepare('SELECT * FROM banners WHERE id=?').get(req.params.id);if(!row)fail('Không tìm thấy banner.',404);atomic(()=>{if(req.body.remove===true){db.prepare('DELETE FROM banners WHERE id=?').run(row.id);audit(req.admin,'banner.delete',row.id);}else{if(typeof req.body.enabled!=='boolean'||!Number.isInteger(req.body.sortOrder)||req.body.sortOrder<0||req.body.sortOrder>10000)fail('Cấu hình chưa hợp lệ.');db.prepare('UPDATE banners SET enabled=?,sort_order=? WHERE id=?').run(req.body.enabled?1:0,req.body.sortOrder,row.id);audit(req.admin,'banner.edit',row.id);}});res.json({ok:true});});
 router.get('/audit',(req,res)=>res.json(page(req,db.prepare('SELECT a.id,u.username,a.action,a.target_id AS targetId,a.metadata,a.created_at AS createdAt FROM admin_audit a LEFT JOIN admin_users u ON u.id=a.admin_id ORDER BY a.created_at DESC,a.id LIMIT 1000').all())));
 router.use((error,_req,res,_next)=>{if(error.status&&error.status<500)return res.status(error.status).json({message:error.message});if(error.type==='entity.too.large')return res.status(413).json({message:'Dữ liệu quá lớn.'});if(error.type==='entity.parse.failed')return res.status(400).json({message:'Dữ liệu không hợp lệ.'});console.error('Admin API failure:',error.code||error.name);res.status(500).json({message:'Không thể xử lý yêu cầu quản trị.'});});
 app.use('/api/admin',router);
 return {atomic,audit};
}
