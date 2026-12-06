import {mkdirSync,existsSync} from 'node:fs';
import {dirname,resolve} from 'node:path';
import express from 'express';
import {randomUUID} from 'node:crypto';
import {createAuthApp} from './app.mjs';
import {runtimeConfig} from './runtime-config.mjs';
const config=runtimeConfig();mkdirSync(dirname(config.dbPath),{recursive:true,mode:0o700});
const {app,close}=createAuthApp(config);
// Route templates only: never log phone queries, identifiers, request bodies, cookies or credentials.
app.set('query parser','simple');
// This logger is mounted at the beginning of the application stack by createAuthApp.
if(config.serveWeb){
 const directory=resolve('dist');if(!existsSync(resolve(directory,'index.html')))throw new Error('Build the frontend before starting the production server.');
 app.use(express.static(directory,{index:false,maxAge:'1h',setHeaders:(res,path)=>{if(path.endsWith('.html'))res.setHeader('Cache-Control','no-store');}}));
 app.get(/.*/,(_req,res)=>{res.set('Cache-Control','no-store');res.sendFile(resolve(directory,'index.html'));});
}
const server=app.listen(config.port,config.host,()=>console.log(JSON.stringify({event:'server.ready',production:config.production,port:config.port,instance:randomUUID()})));
server.requestTimeout=180000;server.headersTimeout=15000;server.keepAliveTimeout=5000;
let stopping=false;for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>{if(stopping)return;stopping=true;server.close(()=>{close();process.exit(0);});server.closeIdleConnections();setTimeout(()=>process.exit(1),15000).unref();});
