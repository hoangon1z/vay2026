import {isIP} from 'node:net';
import {resolve} from 'node:path';
export function runtimeConfig(env=process.env){
 const production=env.NODE_ENV==='production';
 const origins=(env.APP_ORIGINS||(production?'':'http://127.0.0.1:5174,http://localhost:5174')).split(',').filter(Boolean).map(value=>{const url=new URL(value.trim());if(url.origin!==value.trim().replace(/\/$/,''))throw new Error('APP_ORIGINS must contain origins without paths.');if(production&&url.protocol!=='https:')throw new Error('Production APP_ORIGINS requires HTTPS.');return url.origin;});
 if(!origins.length)throw new Error('APP_ORIGINS is required.');
 if(production&&(!env.DATA_KEY_FILE||!env.AUDIT_KEY_FILE))throw new Error('Production requires DATA_KEY_FILE and AUDIT_KEY_FILE.');
 const proxy=(env.TRUST_PROXY||'').split(',').map(value=>value.trim()).filter(Boolean);for(const value of proxy){if(value==='loopback')continue;const [ip,prefix]=value.split('/');const version=isIP(ip);if(!version||(prefix!==undefined&&(!/^\d+$/.test(prefix)||Number(prefix)<(version===4?24:64)||Number(prefix)>(version===4?32:128))))throw new Error('TRUST_PROXY must list explicit trusted proxy IPs or narrow CIDRs.');}
 const port=Number(env.API_PORT||3001);if(!Number.isInteger(port)||port<1||port>65535)throw new Error('Invalid API_PORT.');
 return {production,mfaAvailable:env.ADMIN_MFA_ENABLED==='1',requireMfa:env.ADMIN_MFA_ENABLED==='1'&&(production||env.ADMIN_SECURITY_STRICT==='1'),requireStepUp:env.ADMIN_STEP_UP_ENABLED!=='0'&&(production||env.ADMIN_SECURITY_STRICT==='1'),allowedOrigins:origins,dbPath:resolve(env.DATABASE_PATH||'server/data/app.sqlite'),keyFile:env.DATA_KEY_FILE,auditKeyFile:env.AUDIT_KEY_FILE,port,host:env.API_HOST||'127.0.0.1',trustProxy:proxy.length?proxy:false,serveWeb:production||env.SERVE_WEB==='1'};
}
