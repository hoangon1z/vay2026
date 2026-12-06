import {createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(bytes){let bits=0,value=0,result='';for(const byte of bytes){value=(value<<8)|byte;bits+=8;while(bits>=5){result+=alphabet[(value>>>(bits-5))&31];bits-=5;}}if(bits)result+=alphabet[(value<<(5-bits))&31];return result;}
function decode(secret){let bits=0,value=0;const output=[];for(const char of secret.replace(/=+$/,'').toUpperCase()){const n=alphabet.indexOf(char);if(n<0)throw new Error('Invalid TOTP secret');value=(value<<5)|n;bits+=5;if(bits>=8){output.push((value>>>(bits-8))&255);bits-=8;}}return Buffer.from(output);}
export function totp(secret,time=Date.now(),digits=6){const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(time/30000)));const hmac=createHmac('sha1',decode(secret)).update(counter).digest();const offset=hmac.at(-1)&15;return String((hmac.readUInt32BE(offset)&0x7fffffff)%10**digits).padStart(digits,'0');}
export function verifyTotp(secret,code,{time=Date.now(),lastCounter=-1}={}){if(typeof code!=='string'||!/^\d{6}$/.test(code))return null;const counter=Math.floor(time/30000);for(const n of [counter,counter-1,counter+1]){if(n<=lastCounter||n<0)continue;const expected=totp(secret,n*30000);if(timingSafeEqual(Buffer.from(code),Buffer.from(expected)))return n;}return null;}
export const newTotpSecret=()=>base32(randomBytes(20));
export const rolePermissions={
 owner:['*'],
 reviewer:['overview.read','customers.read','documents.read','customers.edit','customers.verify','customers.request','customers.review','notifications.read','notifications.send','loans.read','loans.review','audit.read'],
 finance:['overview.read','customers.read','wallets.read','wallets.write','loans.read','loans.edit','loans.fund','payments.read','payments.write','withdrawals.read','withdrawals.write','notifications.read','notifications.send','audit.read'],
 support:['overview.read','customers.read','customers.request','customers.review','notifications.read','notifications.send','banners.read','banners.write'],
 auditor:['overview.read','customers.read','loans.read','wallets.read','payments.read','withdrawals.read','notifications.read','banners.read','audit.read'],
};
export function can(role,permission){return rolePermissions[role]?.some(value=>value==='*'||value===permission)??false;}
export function permissionFor(method,path){
 if(['/me','/logout'].includes(path)||path.startsWith('/security/'))return null;
 if(path==='/overview')return 'overview.read';
 if(path==='/customers-export')return 'customers.export';
 if(/^\/customers\/[^/]+\/delete$/.test(path))return 'customers.delete';
 if(/^\/customers\/[^/]+\/verification$/.test(path))return 'customers.verify';
 if(/^\/customers\/[^/]+\/update-request$/.test(path))return 'customers.request';
 if(/^\/customers\/[^/]+\/review$/.test(path))return 'customers.review';
 if(path.endsWith('/withdrawal-pin')||path.endsWith('/login-password'))return 'customers.password';
 if(path.startsWith('/customers'))return method==='GET'?'customers.read':'customers.edit';
 if(path.startsWith('/notifications'))return method==='GET'?'notifications.read':'notifications.send';
 if(path.startsWith('/wallets'))return method==='GET'?'wallets.read':'wallets.write';
 if(path.endsWith('/disbursement'))return 'loans.fund';
 if(path.endsWith('/decision')&&path.startsWith('/loans/'))return 'loans.review';
 if(path.startsWith('/loans'))return method==='GET'?'loans.read':'loans.edit';
 if(path.startsWith('/payments'))return method==='GET'?'payments.read':'payments.write';
 if(path.startsWith('/withdrawals'))return method==='GET'?'withdrawals.read':'withdrawals.write';
 if(path.startsWith('/banners'))return method==='GET'?'banners.read':'banners.write';
 if(path.startsWith('/audit'))return 'audit.read';
 return 'unlisted';
}
export function sensitiveAction(method,path){return method!=='GET'&&(/\/delete$/.test(path)||path==='/customers-export'||/^\/(wallets|payments)\//.test(path)||/\/(disbursement|decision|phone)$/.test(path));}
