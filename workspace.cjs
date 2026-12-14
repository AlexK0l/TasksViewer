"use strict";
const {DatabaseSync} = require("node:sqlite");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const MAX_STATE_BYTES = 5 * 1024 * 1024;
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MEMBER_COOKIE = "__Host-tasksviewer_member";
const cookieFlags = "; Path=/; Secure; HttpOnly; SameSite=Strict";
const clearMemberCookie = MEMBER_COOKIE + "=; Max-Age=0" + cookieFlags;

function validateState(s) {
  if(!s||s.version!==1||!Array.isArray(s.boards)||s.boards.length>100)throw Error("Неверный формат файла");
  const ids=new Set();
  const id=v=>{if(typeof v!=="string"||!v||v.length>100||ids.has(v))throw Error("Некорректный или повторяющийся ID");ids.add(v);return v};
  const str=(v,max=10000)=>{if(typeof v!=="string"||v.length>max)throw Error("Некорректное текстовое поле");return v};
  const arr=(v,max)=>{if(!Array.isArray(v)||v.length>max)throw Error("Некорректный список");return v};
  const required=(v,max)=>{const a=str(v,max).trim();if(!a)throw Error("Пустое название");return a};
  const boards=s.boards.map(b=>({id:id(b.id),title:required(b.title,120),columns:arr(b.columns,100).map(c=>({id:id(c.id),title:required(c.title,120),cards:arr(c.cards,2000).map(t=>{
    const due=str(t.due,10);if(due&&!/^\d{4}-\d{2}-\d{2}$/.test(due))throw Error("Некорректная дата");
    if(!["none","low","medium","high"].includes(t.priority))throw Error("Некорректный приоритет");
    return {id:id(t.id),title:required(t.title,200),description:str(t.description),due,priority:t.priority,assignee:str(t.assignee,120),labels:arr(t.labels,12).map(l=>required(l,40)),checklist:arr(t.checklist,200).map(x=>{if(typeof x.done!=="boolean")throw Error("Некорректный пункт");return {id:id(x.id),text:required(x.text,300),done:x.done}}),comments:arr(t.comments,300).map(x=>({id:id(x.id),text:required(x.text,2000),date:str(x.date,40)}))};
  })}))}));
  return {version:1,active:boards.some(b=>b.id===s.active)?s.active:(boards[0]?.id||null),boards};
}

function canonicalState(input) {
  const clean = validateState(input);
  clean.active = null; // Active board is a device preference, not shared data.
  const text = JSON.stringify(clean);
  if (Buffer.byteLength(text) > MAX_STATE_BYTES) throw Error("Рабочее пространство превышает 5 МБ");
  return text;
}
const EMPTY = canonicalState({version:1,active:null,boards:[]});
function normalizeLogin(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}
function validLogin(value) {
  return /^[a-z0-9][a-z0-9._-]{2,39}$/.test(value) && value !== "admin";
}
function publicMember(row) {
  return {id:row.id,login:row.login,name:row.name,role:row.role,enabled:Boolean(row.enabled)};
}
function tokenHash(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}
function readCookie(header) {
  const raw = String(header || "").split(";").map(x=>x.trim()).find(x=>x.startsWith(MEMBER_COOKIE+"="));
  const value = raw?.slice(MEMBER_COOKIE.length+1) || "";
  return /^[a-f0-9]{64}$/.test(value) ? value : null;
}
function openStore(filename) {
  const db = new DatabaseSync(filename);
  db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON");
  db.exec("CREATE TABLE IF NOT EXISTS workspaces (scope TEXT PRIMARY KEY, revision INTEGER NOT NULL CHECK(revision>=0), state TEXT NOT NULL, updated_at TEXT NOT NULL);"+
    "CREATE TABLE IF NOT EXISTS members (id TEXT PRIMARY KEY, login TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('editor','viewer')), password_hash TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)));"+
    "CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES members(id) ON DELETE CASCADE, expires_at INTEGER NOT NULL);"+
    "CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at); CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);");
  const select = db.prepare("SELECT revision,state,updated_at FROM workspaces WHERE scope=?");
  const insert = db.prepare("INSERT OR IGNORE INTO workspaces(scope,revision,state,updated_at) VALUES(?,0,?,?)");
  const update = db.prepare("UPDATE workspaces SET revision=revision+1,state=?,updated_at=? WHERE scope=? AND revision=?");
  const memberByLogin = db.prepare("SELECT * FROM members WHERE login=?");
  const memberById = db.prepare("SELECT * FROM members WHERE id=?");
  const sessionByToken = db.prepare("SELECT m.* FROM sessions s JOIN members m ON m.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND m.enabled=1");
  function row(scope) {
    return select.get(scope) || {revision:0,state:EMPTY,updated_at:null};
  }
  function payload(row) {return {revision:row.revision,state:JSON.parse(row.state),updatedAt:row.updated_at};}
  function read(scope) {return payload(row(scope));}
  function write(scope,base,state) {
    if (!Number.isSafeInteger(base)||base<0) throw Error("Некорректная версия");
    const text=canonicalState(state);
    db.exec("BEGIN IMMEDIATE");
    try {
      const current=row(scope);
      // Idempotent retry after a response was lost.
      if(current.state===text){db.exec("COMMIT");return {ok:true,...payload(current)};}
      if(current.revision!==base){db.exec("COMMIT");return {ok:false,revision:current.revision};}
      const now=new Date().toISOString();
      insert.run(scope,EMPTY,now);
      if(update.run(text,now,scope,base).changes!==1)throw Error("Concurrent update");
      const next=row(scope);
      db.exec("COMMIT");
      return {ok:true,...payload(next)};
    } catch(e){db.exec("ROLLBACK");throw e;}
  }
  function listMembers(){return db.prepare("SELECT id,login,name,role,enabled FROM members ORDER BY login").all().map(publicMember);}
  function addMember({login,name,role,hash}){
    login=normalizeLogin(login);
    if(!validLogin(login)||typeof name!=="string"||!name.trim()||name.trim().length>80||!["editor","viewer"].includes(role)||!/^scrypt:[a-f0-9]{32}:[a-f0-9]{128}$/.test(hash))throw Error("Некорректные данные сотрудника");
    if(db.prepare("SELECT count(*) n FROM members").get().n>=100)throw Error("Достигнут лимит сотрудников");
    if(memberByLogin.get(login))throw Error("Логин уже занят");
    const id=crypto.randomUUID();
    db.prepare("INSERT INTO members(id,login,name,role,password_hash) VALUES(?,?,?,?,?)").run(id,login,name.trim(),role,hash);
    return publicMember(memberById.get(id));
  }
  function editMember(id, changes) {
    const current=memberById.get(id);
    if(!current)throw Error("Сотрудник не найден");
    const enabled=changes.enabled===undefined?current.enabled:changes.enabled;
    const role=changes.role===undefined?current.role:changes.role;
    const hash=changes.hash===undefined?current.password_hash:changes.hash;
    if(![0,1].includes(enabled)||!["editor","viewer"].includes(role)||!/^scrypt:[a-f0-9]{32}:[a-f0-9]{128}$/.test(hash))throw Error("Некорректные параметры");
    db.exec("BEGIN IMMEDIATE");
    try {
      db.prepare("UPDATE members SET enabled=?,role=?,password_hash=? WHERE id=?").run(enabled,role,hash,id);
      if(!enabled||hash!==current.password_hash)db.prepare("DELETE FROM sessions WHERE user_id=?").run(id);
      db.exec("COMMIT");
    }catch(e){db.exec("ROLLBACK");throw e;}
    return publicMember(memberById.get(id));
  }
  function session(id, expectedHash) {
    // Recheck identity after asynchronous password verification.
    const member=memberById.get(id);
    if(!member||!member.enabled||member.password_hash!==expectedHash)return null;
    const now=Date.now();
    db.prepare("DELETE FROM sessions WHERE expires_at<=?").run(now);
    const token=crypto.randomBytes(32).toString("hex");
    db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").run(tokenHash(token),id,now+SESSION_MS);
    return MEMBER_COOKIE+"="+token+"; Max-Age="+Math.floor(SESSION_MS/1000)+cookieFlags;
  }
  function memberSession(header) {
    const token=readCookie(header);
    if(!token)return null;
    const row=sessionByToken.get(tokenHash(token),Date.now());
    return row?publicMember(row):null;
  }
  function logout(header) {
    const token=readCookie(header);
    if(token)db.prepare("DELETE FROM sessions WHERE token_hash=?").run(tokenHash(token));
  }
  return {db,read,write,listMembers,addMember,editMember,memberByLogin:login=>memberByLogin.get(normalizeLogin(login)),session,memberSession,logout,close:()=>db.close()};
}
function workspaceScope(user,scope){
  if(scope==="shared")return "shared";
  if(scope==="personal")return "personal:"+user.id;
  throw Error("Неизвестное рабочее пространство");
}
function mayWrite(user,scope){return scope==="personal"||user.role==="admin"||user.role==="editor";}
function backup(source,destination) {
  if(fs.existsSync(destination))throw Error("Backup destination already exists");
  const db=new DatabaseSync(source,{readOnly:true});
  try {db.exec("PRAGMA busy_timeout=5000");db.prepare("VACUUM INTO ?").run(destination);}
  finally{db.close();}
  fs.chmodSync(destination,0o600);
  const copy=new DatabaseSync(destination,{readOnly:true});
  try {if(copy.prepare("PRAGMA quick_check").get().quick_check!=="ok")throw Error("Backup integrity check failed");}
  finally{copy.close();}
}
function selfTest(){
  const assert=require("node:assert/strict"),os=require("node:os");
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"tasksviewer-test-"));
  const file=path.join(dir,"test.sqlite");
  let store;
  try {
    store=openStore(file);
    const example={version:1,active:"b",boards:[{id:"b",title:"Board",columns:[{id:"c",title:"Todo",cards:[]}]}]};
    assert.equal(store.read("shared").revision,0);
    assert.equal(store.write("shared",0,example).revision,1);
    assert.equal(store.write("shared",0,example).revision,1);
    assert.equal(store.write("shared",0,{...example,boards:[]}).ok,false);
    assert.throws(()=>store.write("shared",1,{version:1,boards:[{}]}));
    assert.equal(store.read("shared").revision,1);
    const hash="scrypt:"+"a".repeat(32)+":"+"b".repeat(128);
    const a=store.addMember({login:"alice",name:"Alice",role:"editor",hash});
    const b=store.addMember({login:"bob",name:"Bob",role:"viewer",hash});
    assert.throws(()=>store.addMember({login:"ALICE",name:"Other",role:"editor",hash}));
    assert.equal(mayWrite(a,"shared"),true);assert.equal(mayWrite(b,"shared"),false);
    assert.equal(mayWrite(b,"personal"),true);assert.throws(()=>workspaceScope(a,"personal:"+b.id));
    store.write(workspaceScope(a,"personal"),0,example);
    assert.equal(store.read(workspaceScope(b,"personal")).state.boards.length,0);
    const cookie=store.session(a.id,hash).split(";")[0];
    assert.equal(store.memberSession(cookie).id,a.id);
    store.editMember(a.id,{enabled:0});assert.equal(store.memberSession(cookie),null);
    store.editMember(a.id,{enabled:1});const cookie2=store.session(a.id,hash).split(";")[0];
    store.logout(cookie2);assert.equal(store.memberSession(cookie2),null);
    backup(file,path.join(dir,"backup.sqlite"));
    store.close();store=openStore(file);
    assert.equal(store.read("shared").state.boards[0].title,"Board");
    const restored=openStore(path.join(dir,"backup.sqlite"));
    try{assert.equal(restored.read("shared").revision,1);assert.equal(restored.listMembers().length,2);}finally{restored.close();}
    console.log("SQLite: persistence, stale writes, idempotency, validation, roles, private spaces, revocation and backup passed");
  }finally{if(store)store.close();fs.rmSync(dir,{recursive:true,force:true});}
}
if(require.main===module){
  if(process.argv[2]==="--self-test")selfTest();
  else if(process.argv[2]==="--backup"&&process.argv[3]&&process.argv[4])backup(process.argv[3],process.argv[4]);
  else {console.error("Use --self-test or --backup SOURCE DESTINATION");process.exitCode=1;}
}
module.exports={openStore,workspaceScope,mayWrite,normalizeLogin,validLogin,clearMemberCookie,MAX_STATE_BYTES,selfTest};
