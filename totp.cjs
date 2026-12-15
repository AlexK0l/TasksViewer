"use strict";
const crypto=require("node:crypto");
const ALPHABET="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32(bytes){
  let bits=0,value=0,out="";
  for(const byte of bytes){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=ALPHABET[(value>>>(bits-=5))&31]}}
  if(bits)out+=ALPHABET[(value<<(5-bits))&31];return out;
}
function decode32(text){
  let bits=0,value=0;const out=[];
  for(const ch of text){const n=ALPHABET.indexOf(ch);if(n<0)throw Error("Invalid base32");value=(value<<5)|n;bits+=5;if(bits>=8)out.push((value>>>(bits-=8))&255)}
  return Buffer.from(out);
}
function totpCode(secret,counter){
  const msg=Buffer.alloc(8);msg.writeBigUInt64BE(BigInt(counter));
  const digest=crypto.createHmac("sha1",secret).update(msg).digest(),offset=digest[digest.length-1]&15;
  return String((digest.readUInt32BE(offset)&0x7fffffff)%1000000).padStart(6,"0");
}
function equal(a,b){const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&crypto.timingSafeEqual(x,y)}
function initialize(db){
  db.exec("CREATE TABLE IF NOT EXISTS tv_totp (actor TEXT PRIMARY KEY, secret TEXT, pending TEXT, pending_until INTEGER NOT NULL DEFAULT 0, last_step INTEGER NOT NULL DEFAULT -1, recovery TEXT NOT NULL DEFAULT '[]', changed INTEGER NOT NULL DEFAULT 0)");
}
function resetTotp(db,actor,now=Date.now()){
  initialize(db);db.exec("BEGIN IMMEDIATE");
  try{
    db.prepare("INSERT INTO tv_totp(actor,changed) VALUES(?,?) ON CONFLICT(actor) DO UPDATE SET secret=NULL,pending=NULL,pending_until=0,last_step=-1,recovery='[]',changed=excluded.changed").run(actor,now+1);
    db.prepare("DELETE FROM sessions WHERE user_id=?").run(actor);db.exec("COMMIT");
  }catch(e){db.exec("ROLLBACK");throw e}
}
function makeTotp(db,key,clock=Date.now){
  initialize(db);
  const k=crypto.createHmac("sha256",Buffer.from(key,"hex")).update("tasksviewer-totp-v1").digest();
  const select=db.prepare("SELECT * FROM tv_totp WHERE actor=?");
  const seal=(actor,secret)=>{
    const iv=crypto.randomBytes(12),cipher=crypto.createCipheriv("aes-256-gcm",k,iv);cipher.setAAD(Buffer.from(actor));
    const data=Buffer.concat([cipher.update(secret),cipher.final()]);return Buffer.concat([iv,cipher.getAuthTag(),data]).toString("base64");
  };
  const open=(actor,text)=>{
    const bytes=Buffer.from(text,"base64"),decipher=crypto.createDecipheriv("aes-256-gcm",k,bytes.subarray(0,12));
    decipher.setAAD(Buffer.from(actor));decipher.setAuthTag(bytes.subarray(12,28));return Buffer.concat([decipher.update(bytes.subarray(28)),decipher.final()]);
  };
  const hashRecovery=(actor,code)=>crypto.createHmac("sha256",k).update("recovery:"+actor+":"+code).digest("hex");
  const normalize=code=>typeof code==="string"?code.trim().toUpperCase().replace(/[\s-]/g,""):"";
  function codeStep(secret,code,last){
    if(!/^\d{6}$/.test(code))return null;
    const step=Math.floor(clock()/30000);
    for(const n of [step,step-1,step+1])if(n>=0&&n>last&&equal(totpCode(secret,n),code))return n;
    return null;
  }
  function status(actor){const r=select.get(actor);return {enabled:!!r?.secret,pending:!!r?.pending&&r.pending_until>clock(),recoveryCount:r?.secret?JSON.parse(r.recovery).length:0}}
  function begin(actor){
    if(status(actor).enabled)throw Error("Двухфакторная защита уже включена");
    const secret=crypto.randomBytes(20);
    db.prepare("INSERT INTO tv_totp(actor,pending,pending_until) VALUES(?,?,?) ON CONFLICT(actor) DO UPDATE SET pending=excluded.pending,pending_until=excluded.pending_until").run(actor,seal(actor,secret),clock()+600000);
    return {secret:base32(secret)};
  }
  function confirm(actor,code){
    const row=select.get(actor);
    if(!row?.pending||row.pending_until<=clock()||row.secret)throw Error("Начните настройку заново");
    const step=codeStep(open(actor,row.pending),normalize(code),-1);
    if(step===null)throw Error("Неверный код приложения");
    const codes=Array.from({length:8},()=>crypto.randomBytes(8).toString("hex").toUpperCase().match(/.{1,4}/g).join("-"));
    const hashes=codes.map(x=>hashRecovery(actor,normalize(x)));
    db.exec("BEGIN IMMEDIATE");
    try{
      db.prepare("UPDATE tv_totp SET secret=pending,pending=NULL,pending_until=0,last_step=?,recovery=?,changed=? WHERE actor=?").run(step,JSON.stringify(hashes),clock()+1,actor);
      db.prepare("DELETE FROM sessions WHERE user_id=?").run(actor);db.exec("COMMIT");
    }catch(e){db.exec("ROLLBACK");throw e}
    return {codes};
  }
  function check(actor,raw){
    const row=select.get(actor);if(!row?.secret)return true;
    const code=normalize(raw);
    if(/^\d{6}$/.test(code)){
      const step=codeStep(open(actor,row.secret),code,row.last_step);
      if(step===null)return false;
      return db.prepare("UPDATE tv_totp SET last_step=? WHERE actor=? AND last_step<?").run(step,actor,step).changes===1;
    }
    if(!/^[A-F0-9]{16}$/.test(code))return false;
    const hashes=JSON.parse(row.recovery),hash=hashRecovery(actor,code),index=hashes.findIndex(x=>equal(x,hash));
    if(index<0)return false;hashes.splice(index,1);
    return db.prepare("UPDATE tv_totp SET recovery=? WHERE actor=? AND recovery=?").run(JSON.stringify(hashes),actor,row.recovery).changes===1;
  }
  function disable(actor,code){if(!status(actor).enabled||!check(actor,code))throw Error("Неверный код двухфакторной защиты");resetTotp(db,actor,clock())}
  function sessionAllowed(actor,issued){return Number.isSafeInteger(issued)&&issued>=(select.get(actor)?.changed||0)}
  return {status,begin,confirm,check,disable,sessionAllowed};
}
module.exports={makeTotp,resetTotp,totpCode,decode32};
