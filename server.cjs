"use strict";
// Server-side password gate modeled on RegionalResearch. No npm dependencies.
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { promisify } = require("node:util");
const {openStore,workspaceScope,mayWrite,normalizeLogin,validLogin,clearMemberCookie,MAX_STATE_BYTES,selfTest:sqliteTest} = require("./workspace.cjs");
const {teamStore,renderModel,MAX_FILE,failure}=require("./team.cjs");
const {makeTotp,resetTotp,totpCode,decode32}=require("./totp.cjs");
const scrypt = promisify(crypto.scrypt);
const COOKIE = "__Host-tasksviewer_session";
const MAX_AGE = 30 * 24 * 60 * 60;
const MAX_BODY = 8192;
const hashPattern = /^scrypt:([a-f0-9]{32}):([a-f0-9]{128})$/;
const flags = "; Path=/; Secure; HttpOnly; SameSite=Strict";
const clearCookie = COOKIE + "=; Max-Age=0" + flags;

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const digest = await scrypt(password, salt, 64);
  return "scrypt:" + salt.toString("hex") + ":" + digest.toString("hex");
}

function makeAuth(hash, key, now = Date.now) {
  const m = hashPattern.exec(hash || "");
  if (!m || !/^[a-f0-9]{64}$/.test(key || "")) {
    throw Error("Password hash and separate 32-byte session key are required");
  }
  const salt = Buffer.from(m[1], "hex"), expected = Buffer.from(m[2], "hex");
  const sign = payload => crypto.createHmac("sha256", Buffer.from(key, "hex"))
    .update("tasksviewer-session-v2:admin:" + hash + ":" + payload).digest("hex");
  return {
    async passwordMatches(value) {
      if (typeof value !== "string" || !value || Buffer.byteLength(value) > 1024) return false;
      const actual = await scrypt(value, salt, 64);
      return crypto.timingSafeEqual(expected, actual);
    },
    cookie() {
      const payload = now() + "." + crypto.randomBytes(16).toString("hex");
      return COOKIE + "=" + payload + "." + sign(payload) + "; Max-Age=" + MAX_AGE + flags;
    },
    valid(header = "") {
      const found = String(header).split(";").map(x => x.trim())
        .find(x => x.startsWith(COOKIE + "="));
      const match = /^(\d{13})\.([a-f0-9]{32})\.([a-f0-9]{64})$/.exec(found?.slice(COOKIE.length + 1) || "");
      if (!match) return false;
      const elapsed = now() - Number(match[1]);
      if (elapsed < 0 || elapsed >= MAX_AGE * 1000) return false;
      return crypto.timingSafeEqual(Buffer.from(match[3], "hex"),
        Buffer.from(sign(match[1] + "." + match[2]), "hex"));
    }
  };
}

const THEME_BOOTSTRAP = "<script>(function initTheme(win, doc) {\n  const key = \"tasksviewer.theme.v1\";\n  const valid = value => [\"system\", \"light\", \"dark\"].includes(value) ? value : \"system\";\n  let preference = \"system\";\n  try { preference = valid(win.localStorage.getItem(key)); } catch {}\n  const media = typeof win.matchMedia === \"function\" ? win.matchMedia(\"(prefers-color-scheme: dark)\") : null;\n  let toggle;\n  const effective = () => preference === \"system\" ? (media?.matches ? \"dark\" : \"light\") : preference;\n  const apply = () => {\n    const dark = effective() === \"dark\";\n    doc.documentElement.dataset.theme = dark ? \"dark\" : \"light\";\n    if (toggle) {\n      const label = dark ? \"Включить светлую тему\" : \"Включить тёмную тему\";\n      toggle.title = label;\n      toggle.setAttribute(\"aria-label\", label);\n    }\n  };\n  apply();\n  const bind = () => {\n    toggle = doc.getElementById(\"theme-toggle\");\n    if (!toggle) return;\n    apply();\n    toggle.addEventListener(\"click\", () => {\n      preference = effective() === \"dark\" ? \"light\" : \"dark\";\n      try { win.localStorage.setItem(key, preference); } catch {}\n      apply();\n    });\n  };\n  if (doc.readyState === \"loading\") doc.addEventListener(\"DOMContentLoaded\", bind, {once:true});\n  else bind();\n  if (media?.addEventListener) media.addEventListener(\"change\", apply);\n  else if (media?.addListener) media.addListener(apply);\n  win.addEventListener(\"storage\", event => {\n    if (event.key !== key && event.key !== null) return;\n    try { if (event.storageArea && event.storageArea !== win.localStorage) return; } catch { return; }\n    preference = valid(event.newValue);\n    apply();\n  });\n})(window,document);</script>";
const THEME_BUTTON = "<div class=\"login-theme\"><button id=\"theme-toggle\" class=\"theme-toggle\" type=\"button\" aria-label=\"Включить тёмную тему\" title=\"Включить тёмную тему\"><svg class=\"theme-moon\" aria-hidden=\"true\" focusable=\"false\" width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M20.9 13.35A9 9 0 0 1 10.65 3.1a9 9 0 1 0 10.25 10.25Z\"/></svg><svg class=\"theme-sun\" aria-hidden=\"true\" focusable=\"false\" width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\"><circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42\"/></svg></button></div>";

function loginPage(error = "") {
  // Error text is chosen only from fixed strings below, never user input.
  return '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Вход — TasksViewer</title>' + THEME_BOOTSTRAP + '<style>' +
    ":root{color-scheme:light;font:13px/1.5 \"Segoe UI\",Arial,system-ui,sans-serif;--bg:#f4f5f7;--panel:#fff;--text:#252a31;--muted:#626a76;--line:#d8dce2;--error:#a42d2d;--blue:#245a9c;--hover:#eef0f3;--input:#fff;--link:#245a9c}:root[data-theme=\"dark\"]{color-scheme:dark;--bg:#202225;--panel:#2b2e32;--text:#e7e9ed;--muted:#a9afb8;--line:#41454c;--error:#f0a2a2;--blue:#245a9c;--hover:#383c42;--input:#25282c;--link:#86b6ee}*{box-sizing:border-box}button,input,select{font:inherit;color:var(--text);border:1px solid var(--line);border-radius:4px;padding:7px 9px;background:var(--input)}button{cursor:pointer;background:var(--panel)}button:hover{background:var(--hover)}button:disabled{opacity:.5;cursor:default}input:focus-visible,select:focus-visible,button:focus-visible,summary:focus-visible,a:focus-visible{outline:2px solid var(--link);outline-offset:2px}a{color:var(--link)}.muted,p{color:var(--muted)}.theme-toggle{display:inline-flex;align-items:center;justify-content:center;flex:0 0 auto;width:32px;height:32px;padding:0;border:1px solid var(--line);border-radius:4px;background:var(--panel)}.theme-toggle svg{display:block;width:17px;height:17px}.theme-toggle .theme-sun{display:none}:root[data-theme=\"dark\"] .theme-toggle .theme-moon{display:none}:root[data-theme=\"dark\"] .theme-toggle .theme-sun{display:block}.login-theme{display:flex;align-items:center}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);padding:20px}main{width:min(380px,100%);background:var(--panel);border:1px solid var(--line);border-radius:5px;padding:25px}.login-head{display:flex;align-items:center;gap:8px;margin-bottom:20px}.login-head .login-theme{margin-left:auto}.mark{display:grid;grid-template-columns:repeat(2,1fr);gap:3px;width:23px;height:23px;padding:4px;border-radius:3px;background:var(--blue)}.mark i{background:white;border-radius:1px}.mark i+i{height:65%}h1{font-size:18px;font-weight:650;margin:0;color:var(--text)}h2{font-size:17px;margin:0 0 4px;font-weight:650}p{font-size:12px;line-height:1.55;margin:5px 0 15px}label{display:block;font-weight:500;margin:13px 0 5px}form input,form button[type=submit]{width:100%;min-height:34px}form button[type=submit]{margin-top:16px;background:var(--blue);color:white;border-color:var(--blue);font-weight:600}form button[type=submit]:hover{background:#19467f}.error{color:var(--error);min-height:1.3em;font-size:12px;margin:12px 0 0}.error:empty{display:none}form details{margin-top:13px}form summary{cursor:pointer;color:var(--muted);font-size:12px}"+'</style></head>'+     '<body><main><div class="login-head"><div class="mark" aria-hidden="true"><i></i><i></i></div><h1>TasksViewer</h1>' + THEME_BUTTON + '</div><h2>Вход в систему</h2><p>Сеанс сохраняется на 30 дней.</p><form action="/api/auth/login" method="post"><label for="username">Логин</label><input id="username" name="username" type="text" maxlength="40" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus><label for="password">Пароль</label><input id="password" name="password" type="password" maxlength="1024" autocomplete="current-password" required><label for="otp">Код 2FA (если включена)</label><input id="otp" name="otp" type="text" maxlength="24" autocomplete="one-time-code" placeholder="Код приложения или резервный"><button type="submit">Войти</button></form><p class="error" role="alert">'+error+'</p></main></body></html>';
}

function membersPage(actorId="admin") {
  return '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Сотрудники — TasksViewer</title>'+THEME_BOOTSTRAP+'<style>'+
  ":root{color-scheme:light;font:13px/1.5 \"Segoe UI\",Arial,system-ui,sans-serif;--bg:#f4f5f7;--panel:#fff;--text:#252a31;--muted:#626a76;--line:#d8dce2;--error:#a42d2d;--blue:#245a9c;--hover:#eef0f3;--input:#fff;--link:#245a9c}:root[data-theme=\"dark\"]{color-scheme:dark;--bg:#202225;--panel:#2b2e32;--text:#e7e9ed;--muted:#a9afb8;--line:#41454c;--error:#f0a2a2;--blue:#245a9c;--hover:#383c42;--input:#25282c;--link:#86b6ee}*{box-sizing:border-box}button,input,select{font:inherit;color:var(--text);border:1px solid var(--line);border-radius:4px;padding:7px 9px;background:var(--input)}button{cursor:pointer;background:var(--panel)}button:hover{background:var(--hover)}button:disabled{opacity:.5;cursor:default}input:focus-visible,select:focus-visible,button:focus-visible,summary:focus-visible,a:focus-visible{outline:2px solid var(--link);outline-offset:2px}a{color:var(--link)}.muted,p{color:var(--muted)}.theme-toggle{display:inline-flex;align-items:center;justify-content:center;flex:0 0 auto;width:32px;height:32px;padding:0;border:1px solid var(--line);border-radius:4px;background:var(--panel)}.theme-toggle svg{display:block;width:17px;height:17px}.theme-toggle .theme-sun{display:none}:root[data-theme=\"dark\"] .theme-toggle .theme-moon{display:none}:root[data-theme=\"dark\"] .theme-toggle .theme-sun{display:block}.login-theme{display:flex;align-items:center}body{background:var(--bg);color:var(--text);margin:0}main{max-width:1120px;margin:0 auto;padding:18px}header{display:flex;align-items:center;gap:12px;flex-wrap:wrap;border-bottom:1px solid var(--line);padding:0 0 12px;margin-bottom:15px}header h1{flex:1;margin:0;font-size:21px;font-weight:650}header a{text-decoration:none}header a:hover{text-decoration:underline}.panel{background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:14px 16px;margin-bottom:12px}.panel h2{font-size:15px;font-weight:650;margin:0 0 8px}.panel p{font-size:12px;line-height:1.5;margin:6px 0 12px}label{display:flex;flex-direction:column;gap:4px;font-size:12px;font-weight:500}input,select{min-width:0}button.primary{color:#fff;background:var(--blue);border-color:var(--blue);font-weight:600}button.primary:hover{background:#19467f}dialog{border:1px solid var(--line);border-radius:5px;background:var(--panel);color:var(--text);max-width:calc(100vw - 24px);padding:18px}dialog::backdrop{background:#15191f70}form{display:flex;gap:8px;flex-wrap:wrap;align-items:end}#create label{flex:1;min-width:135px}#create button{flex:0 0 auto}#list{border-top:1px solid var(--line)}.member{border-bottom:1px solid var(--line);padding:9px 0;display:grid;grid-template-columns:minmax(150px,1fr) 150px 105px 132px;gap:8px;align-items:center}.name{min-width:0;overflow-wrap:anywhere}.name strong{font-weight:600}.name div{font-size:12px;color:var(--muted)}#message{font-size:12px;min-height:0;margin:8px 0 0}#message:empty{display:none}@media(max-width:680px){main{padding:10px}.panel{padding:10px}.member{grid-template-columns:1fr 1fr}.member .name{grid-column:1/-1}.member select{grid-column:1/-1}#create label{min-width:120px}header h1{font-size:18px}}"+
  '</style></head><body><main><header><h1>Сотрудники</h1>'+THEME_BUTTON+'<a href="/">← Рабочее пространство</a></header><section class="panel"><h2>Добавить сотрудника</h2><p class="muted">Роли: администратор — управление, редактор — изменение, наблюдатель — просмотр. Основная учётная запись защищена. Передавайте пароли безопасным способом.</p><form id="create"><label>Имя<input name="name" maxlength="80" required></label><label>Логин<input name="login" minlength="3" maxlength="40" required></label><label>Пароль<input name="password" type="password" minlength="8" maxlength="128" autocomplete="new-password" required></label><label>Роль<select name="role"><option value="editor">Редактор</option><option value="viewer">Наблюдатель</option><option value="admin">Администратор</option></select></label><button class="primary">Создать</button></form><p id="message" role="status"></p></section><section class="panel"><h2>Учётные записи</h2><div id="list"></div></section><dialog id="reset-dialog"><form id="reset-password"><label>Новый пароль<input id="reset-value" type="password" minlength="8" maxlength="128" autocomplete="new-password" required></label><button class="primary" type="submit">Сменить</button><button type="button" id="reset-cancel">Отмена</button></form></dialog></main>'+
  '<script>const actorId='+JSON.stringify(actorId)+';const q=id=>document.getElementById(id);const msg=t=>q("message").textContent=t;function askPassword(){return new Promise(resolve=>{const d=q("reset-dialog"),input=q("reset-value"),form=q("reset-password");let result=null;input.value="";form.onsubmit=e=>{e.preventDefault();result=input.value;d.close()};q("reset-cancel").onclick=()=>d.close();d.addEventListener("close",()=>{input.value="";resolve(result)},{once:true});d.showModal();input.focus()})}async function api(url,data){const r=await fetch(url+"?actor="+encodeURIComponent(actorId),data===undefined?{cache:"no-store"}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({...data,actor:actorId})});if(r.status===401){location.replace("/login");throw Error("Требуется вход")}if(r.status===403){location.replace("/");throw Error("Права доступа изменились")}const d=await r.json();if(!r.ok)throw Error(d.error||"Ошибка");return d}function el(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n}function action(text,fn){const b=el("button",text);b.type="button";b.onclick=async()=>{b.disabled=true;try{await fn();await load()}catch(e){msg(e.message)}finally{b.disabled=false}};return b}async function load(){const {members}=await api("/api/members");q("list").replaceChildren();for(const m of members){const row=el("div");row.className="member";const name=el("div");name.className="name";name.append(el("strong",m.name),el("div",m.login+" · "+(m.enabled?"Активен":"Отключён")));const role=el("select");role.setAttribute("aria-label","Роль "+m.login);for(const [v,t] of [["editor","Редактор"],["viewer","Наблюдатель"],["admin","Администратор"]]){const o=el("option",t);o.value=v;role.append(o)}role.value=m.role;role.onchange=async()=>{const next=role.value;if(next===m.role)return;if((next==="admin"||m.role==="admin")&&!confirm(next==="admin"?"Предоставить "+m.login+" права администратора? Он сможет управлять аккаунтами и ролями.":"Отозвать права администратора у "+m.login+"?")){role.value=m.role;return}role.disabled=true;try{await api("/api/members/edit",{id:m.id,role:next});msg("Роль изменена");if(m.id===actorId&&next!=="admin"){location.replace("/");return}await load()}catch(e){msg(e.message);role.value=m.role}finally{role.disabled=false}};row.append(name,role,action(m.enabled?"Отключить":"Включить",async()=>{if(confirm("Изменить доступ "+m.login+"?")){await api("/api/members/edit",{id:m.id,enabled:!m.enabled});msg("Доступ изменён")}}),action("Сменить пароль",async()=>{const p=await askPassword();if(p===null)return;if(!confirm("Сменить пароль и завершить сеансы сотрудника?"))return;await api("/api/members/edit",{id:m.id,password:p});msg("Пароль изменён")}));q("list").append(row)}if(!members.length)q("list").append(el("p","Сотрудников пока нет"))}q("create").onsubmit=async e=>{e.preventDefault();const form=e.currentTarget,button=form.querySelector("button");button.disabled=true;try{const data=Object.fromEntries(new FormData(form));if(data.role==="admin"&&!confirm("Создать администратора с правом управления сотрудниками и ролями?"))return;await api("/api/members",data);form.reset();msg("Сотрудник создан");await load()}catch(e){msg(e.message)}finally{button.disabled=false}};load().catch(e=>msg(e.message));</script></body></html>';
}

function makeServer({auth, host, boardHtml, store, sessionKey}) {
  const team=teamStore(store),totp=makeTotp(store.db,sessionKey);
  const revisionOf=store.db.prepare("SELECT revision FROM workspaces WHERE scope=?");
  const streams=new Set();
  let uploads=0;
  const marker = '<button id="export"';
  if (!boardHtml.includes(marker)) throw Error("Board toolbar marker not found");
  const board = renderModel(boardHtml).replace("</head>",'<link rel="manifest" href="/manifest.webmanifest"></head>').replace('<html lang="ru">','<html lang="ru" data-server="1">').replace(marker, '<form method="post" action="/api/auth/logout" style="margin:0"><button class="ghost" type="submit">Выйти</button></form>' + marker);
  const origin = "https://" + host;
  const attempts = new Map();
  let globalWindow = {start: 0, count: 0}, inFlight = 0;
  function allowAttempt(ip) {
    const now = Date.now(), period = 60_000;
    if (now - globalWindow.start >= period) { globalWindow = {start: now, count: 0}; attempts.clear(); }
    const count = attempts.get(ip) || 0;
    if (count >= 8 || globalWindow.count >= 24 || inFlight >= 2) return false;
    attempts.set(ip, count + 1);
    globalWindow.count++;
    return true;
  }
  function send(req, res, status, body = "", extra = {}) {
    res.writeHead(status, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "same-origin",
      "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; manifest-src 'self'; worker-src 'self'",
      ...extra
    });
    res.end(req.method === "HEAD" ? undefined : body);
  }
  function redirect(req, res, to, extra = {}) {
    send(req, res, 303, "", {Location: to, ...extra});
  }
  function json(req,res,status,data){send(req,res,status,JSON.stringify(data),{"Content-Type":"application/json; charset=utf-8"});}
  function principal(req){
    if(auth.valid(req.headers.cookie)){
      const token=String(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="));
      const issued=Number(token?.slice(COOKIE.length+1).split(".")[0]);
      if(totp.sessionAllowed("admin",issued))return {id:"admin",login:"admin",name:"Администратор",role:"admin"};
    }
    return store.memberSession(req.headers.cookie);
  }
  async function readJson(req,max) {
    if(String(req.headers["content-type"]||"").split(";")[0]!=="application/json")throw Error("Требуется JSON");
    if(Number(req.headers["content-length"]||0)>max)throw Error("Слишком большой запрос");
    let size=0;const chunks=[];
    for await(const chunk of req){size+=chunk.length;if(size>max)throw Error("Слишком большой запрос");chunks.push(chunk);}
    const value=JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if(!value||typeof value!=="object"||Array.isArray(value))throw Error("Некорректный запрос");
    return value;
  }
  function passwordOK(value){return typeof value==="string"&&Array.from(value).length>=8&&Buffer.byteLength(value)<=1024;}
  async function handleAPI(req,res,route,user,url) {
    if(!user)return json(req,res,401,{error:"Требуется вход"});
    const get=req.method==="GET"||req.method==="HEAD";
    if(!get&&req.headers.origin!==origin)return json(req,res,403,{error:"Недопустимый источник запроса"});
    if(route==="/api/me"&&get)return json(req,res,200,{user,directory:team.directory()});
    const actorParam=url.searchParams.get("actor");
    if(actorParam!==null&&actorParam!==user.id)return json(req,res,403,{error:"Учётная запись изменилась"});
    if(route==="/api/workspace"){
      let scope;
      const requested=url.searchParams.get("scope")||"shared";
      const actor=url.searchParams.get("actor");
      if(actor!==null&&actor!==user.id)return json(req,res,403,{error:"Учётная запись изменилась"});
      try{scope=workspaceScope(user,requested);}catch(e){return json(req,res,400,{error:e.message});}
      if(get){
        const current=team.read(user,requested);
        if(url.searchParams.get("since")===String(current.revision))return send(req,res,204);
        return json(req,res,200,current);
      }
      if(req.method!=="POST")return json(req,res,405,{error:"Метод не поддерживается"});
      if(!mayWrite(user,requested))return json(req,res,403,{error:"Только просмотр общих досок"});
      let data;
      try{data=await readJson(req,MAX_STATE_BYTES*2+65536);}catch(e){return json(req,res,400,{error:"Некорректные данные или превышен лимит 5 МБ"});}
      // Permissions are rechecked after the asynchronous body read.
      const currentUser=principal(req);
      if(data.actor!==undefined&&data.actor!==user.id)return json(req,res,403,{error:"Учётная запись изменилась"});
      if(!currentUser||currentUser.id!==user.id||!mayWrite(currentUser,requested))return json(req,res,403,{error:"Доступ изменился"});
      let result;
      try{result=team.write(currentUser,requested,data.revision,data.state,data.base);}catch(e){
        if(e.code?.startsWith("ERR_SQLITE"))throw e;
        return json(req,res,e.status||400,{error:e.message});
      }
      return json(req,res,200,result);
    }
    const q=(key)=>url.searchParams.get(key)||"";
    const requested=q("scope")||"shared";
    function live(){
      const current=principal(req);
      if(!current||current.id!==user.id)failure("Доступ изменился",403);
      return current;
    }
    const teamRoutes=new Set(["/api/overview","/api/access","/api/history","/api/inbox","/api/card-info","/api/file","/api/files/upload","/api/files/remove","/api/security","/api/profile/password","/api/profile/2fa","/api/events"]);
    if(teamRoutes.has(route)){
      try {
        if(route==="/api/overview"&&get)return json(req,res,200,team.overview(user));
        if(route==="/api/history"&&get)return json(req,res,200,{events:team.history(user,requested,q("board"),q("card"))});
        if(route==="/api/inbox"&&get)return json(req,res,200,{notices:team.inbox(user)});
        if(route==="/api/security"&&get)return json(req,res,200,{events:team.securityLog(user)});
        if(route==="/api/profile/2fa"&&get)return json(req,res,200,totp.status(user.id));
        if(route==="/api/access"&&get)return json(req,res,200,team.getAccess(user,q("board")));
        if(route==="/api/card-info"&&get){
          if(!q("board")||!q("card"))failure("Укажите карточку");
          return json(req,res,200,team.cardInfo(user,requested,q("board"),q("card")));
        }
        if(route==="/api/file"&&get){
          const file=team.file(user,q("id"));
          return send(req,res,200,Buffer.from(file.content),{"Content-Type":"application/octet-stream","Content-Disposition":"attachment; filename=\"attachment\"; filename*=UTF-8''"+encodeURIComponent(file.name).replace(/['()*]/g,x=>"%"+x.charCodeAt(0).toString(16).toUpperCase()),"Content-Length":file.size});
        }
        if(route==="/api/events"&&req.method==="GET"){
          if(streams.size>=100)return json(req,res,429,{error:"Лимит подключений"});
          res.writeHead(200,{"Content-Type":"text/event-stream; charset=utf-8","Cache-Control":"no-store, no-transform","X-Accel-Buffering":"no","X-Content-Type-Options":"nosniff"});
          res.flushHeaders();
          let previous="",ticks=0;
          const emit=()=>{
            try{
              const current=principal(req);
              if(!current||current.id!==user.id){res.end();return}
              const key=(revisionOf.get("shared")?.revision||0)+":"+(revisionOf.get("personal:"+current.id)?.revision||0)+":"+current.role;
              if(key!==previous){previous=key;res.write("event: change\ndata: 1\n\n");}
              else if(++ticks%5===0)res.write(": heartbeat\n\n");
            }catch{res.end()}
          };
          const timer=setInterval(emit,2500);
          streams.add(res);res.on("close",()=>{clearInterval(timer);streams.delete(res)});
          emit();return;
        }
        if(req.method!=="POST")return json(req,res,405,{error:"Метод не поддерживается"});
        if(route==="/api/files/upload"){
          if(uploads>=2)failure("Слишком много загрузок",429);
          if(!q("board")||!q("card"))failure("Укажите карточку");
          if(String(req.headers["content-type"]||"").split(";")[0]!=="application/octet-stream")failure("Некорректный тип запроса",415);
          if(Number(req.headers["content-length"]||0)>MAX_FILE)failure("Файл больше 5 МБ",413);
          uploads++;
          try{
            let size=0;const chunks=[];
            for await(const chunk of req){size+=chunk.length;if(size>MAX_FILE)failure("Файл больше 5 МБ",413);chunks.push(chunk)}
            return json(req,res,201,team.upload(live(),requested,q("board"),q("card"),q("name"),Buffer.concat(chunks)));
          }finally{uploads--}
        }
        const data=await readJson(req,16384);
        const current=live();
        if(data.actor!==undefined&&data.actor!==current.id)failure("Учётная запись изменилась",403);
        if(route==="/api/access")return json(req,res,200,team.setAccess(current,q("board"),data));
        if(route==="/api/inbox"){team.markSeen(current,data.id??null);return json(req,res,200,{ok:true});}
        if(route==="/api/files/remove"){team.removeFile(current,data.id);return json(req,res,200,{ok:true});}
        if(route==="/api/profile/2fa"){
          if(!allowAttempt("2fa:"+current.id))failure("Слишком много попыток. Повторите через минуту",429);
          inFlight++;
          try{
            if(data.action==="confirm"){
              const result=totp.confirm(current.id,data.code);team.security(current,"2fa_enabled",current.id);
              return json(req,res,200,result);
            }
            if(!["begin","disable"].includes(data.action))failure("Неизвестное действие");
            const row=current.id==="admin"?null:store.memberByLogin(current.login);
            const verifier=current.id==="admin"?auth:row?makeAuth(row.password_hash,sessionKey):null;
            if(!verifier||!await verifier.passwordMatches(data.current))failure("Неверный текущий пароль");
            const verified=live();
            if(row&&store.memberByLogin(verified.login)?.password_hash!==row.password_hash)failure("Пароль уже изменился",409);
            if(data.action==="begin")return json(req,res,200,totp.begin(verified.id));
            totp.disable(verified.id,data.code);team.security(verified,"2fa_disabled",verified.id);return json(req,res,200,{ok:true});
          }finally{inFlight--}
        }
        if(route==="/api/profile/password"){
          if(current.id==="admin")failure("Пароль основной учётной записи меняется на сервере",403);
          if(!passwordOK(data.password)||!passwordOK(data.current))failure("Пароль от 8 символов");
          if(inFlight>=2)failure("Повторите позже",429);
          inFlight++;
          try{
            const row=store.memberByLogin(current.login);
            if(!row||!await makeAuth(row.password_hash,sessionKey).passwordMatches(data.current))failure("Неверный текущий пароль",400);
            const hash=await hashPassword(data.password);
            const verified=live(),latest=store.memberByLogin(verified.login);
            if(!latest||latest.password_hash!==row.password_hash)failure("Пароль уже изменился",409);
            store.editMember(current.id,{hash});team.security(current,"password_change",current.id);
            return json(req,res,200,{ok:true});
          }finally{inFlight--}
        }
        return json(req,res,405,{error:"Метод не поддерживается"});
      }catch(e){if(e.code?.startsWith("ERR_SQLITE"))throw e;return json(req,res,e.status||400,{error:e.message});}
    }
    if(route==="/api/members"||route==="/api/members/edit"){
      if(user.role!=="admin")return json(req,res,403,{error:"Требуются права администратора"});
      const actor=url.searchParams.get("actor");
      if(actor!==null&&actor!==user.id)return json(req,res,403,{error:"Учётная запись изменилась"});
      // A delegated admin can be demoted or disabled while a body or password
      // hash is being processed. Recheck the live role immediately before writes.
      const stillAdmin=()=>{const current=principal(req);return current?.id===user.id&&current.role==="admin";};
      if(route==="/api/members"&&get)return json(req,res,200,{members:store.listMembers()});
      if(req.method!=="POST")return json(req,res,405,{error:"Метод не поддерживается"});
      if(inFlight>=2)return json(req,res,429,{error:"Повторите позже"});
      inFlight++;
      try {
        const d=await readJson(req,8192);
        if((d.actor!==undefined&&d.actor!==user.id)||!stillAdmin())return json(req,res,403,{error:"Права доступа изменились"});
        if(route==="/api/members"){
          if(!validLogin(normalizeLogin(d.login))||!passwordOK(d.password))return json(req,res,400,{error:"Логин 3–40 латинских символов, пароль от 8 символов"});
          const hash=await hashPassword(d.password);
          if(!stillAdmin())return json(req,res,403,{error:"Права доступа изменились"});
          const member=store.addMember({login:d.login,name:d.name,role:d.role,hash});team.security(user,"member_create",member.id);return json(req,res,201,{member});
        }
        const changes={};
        if("enabled" in d){if(typeof d.enabled!=="boolean")throw Error("Некорректный статус");changes.enabled=d.enabled?1:0;}
        if("role" in d)changes.role=d.role;
        if("password" in d){if(!passwordOK(d.password))throw Error("Пароль от 8 символов");changes.hash=await hashPassword(d.password);}
        if(typeof d.id!=="string"||!Object.keys(changes).length)throw Error("Некорректный запрос");
        if(d.id==="admin")return json(req,res,403,{error:"Основная учётная запись защищена"});
        if(!stillAdmin())return json(req,res,403,{error:"Права доступа изменились"});
        const member=store.editMember(d.id,changes);team.security(user,"member_edit",member.id);return json(req,res,200,{member});
      }catch(e){if(e.code?.startsWith("ERR_SQLITE"))throw e;return json(req,res,400,{error:"Не удалось сохранить: "+e.message});}
      finally{inFlight--;}
    }
    return json(req,res,404,{error:"Не найдено"});
  }
  async function handler(req, res) {
    if (String(req.headers.host || "").toLowerCase() !== host) return send(req,res,400,"Bad host");
    const url=new URL(req.url||"/",origin);
    const route=url.pathname;
    const user=principal(req);
    const valid=Boolean(user);
    if(route.startsWith("/api/")&&!["/api/auth/login","/api/auth/logout"].includes(route))return handleAPI(req,res,route,user,url);
    if (req.method === "GET" || req.method === "HEAD") {
      if(route==="/manifest.webmanifest")return send(req,res,200,JSON.stringify({name:"TasksViewer",short_name:"TasksViewer",id:"/",start_url:"/",scope:"/",display:"standalone",background_color:"#172132",theme_color:"#2563eb",icons:[{src:"/app-icon.svg",sizes:"any",type:"image/svg+xml",purpose:"any"}]}),{"Content-Type":"application/manifest+json"});
      if(route==="/app-icon.svg")return send(req,res,200,'<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512"><rect width="512" height="512" rx="100" fill="#2563eb"/><rect x="112" y="106" width="118" height="300" rx="22" fill="#fff"/><rect x="282" y="106" width="118" height="205" rx="22" fill="#fff"/></svg>',{"Content-Type":"image/svg+xml"});
      if(route==="/sw.js")return send(req,res,200,'self.addEventListener("install",()=>self.skipWaiting());self.addEventListener("activate",e=>e.waitUntil(self.clients.claim()));self.addEventListener("fetch",e=>{});',{"Content-Type":"application/javascript","Service-Worker-Allowed":"/"});
      if (route === "/login") return valid ? redirect(req,res,"/") : send(req,res,200,loginPage());
      if(route==="/members")return !valid?redirect(req,res,"/login"):user.role==="admin"?send(req,res,200,membersPage(user.id)):send(req,res,403,"Forbidden");
      if (route === "/" || route === "/index.html") {
        return valid ? send(req,res,200,board) : redirect(req,res,"/login");
      }
      return send(req,res,404,"Not found");
    }
    if (req.method !== "POST" || !["/api/auth/login","/api/auth/logout"].includes(route)) {
      return send(req,res,405,"Method not allowed");
    }
    if (req.headers.origin !== origin) return send(req,res,403,"Forbidden");
    if (route === "/api/auth/logout") {if(user)team.security(user,"logout");store.logout(req.headers.cookie);return redirect(req,res,"/login",{"Set-Cookie":[clearCookie,clearMemberCookie]});}
    if (String(req.headers["content-type"] || "").split(";")[0] !== "application/x-www-form-urlencoded") {
      return send(req,res,415,"Unsupported content type");
    }
    const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",").at(-1).trim().slice(0,100);
    if (!allowAttempt(ip)) return send(req,res,429,loginPage("Слишком много попыток. Повторите через минуту."),{"Retry-After":"60"});
    inFlight++;
    try {
      let size = 0;
      const chunks = [];
      for await (const chunk of req) {
        size += chunk.length;
        if (size > MAX_BODY) { req.destroy(); return; }
        chunks.push(chunk);
      }
      const form=new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      const password=form.get("password"),login=normalizeLogin(form.get("username")),code=form.get("otp");
      if(!login)return send(req,res,401,loginPage("Введите логин и пароль"));
      if(login!=="admin"){
        const member=store.memberByLogin(login);
        // Unknown/disabled users take the same password hashing path as valid ones.
        const candidate=member&&member.enabled?makeAuth(member.password_hash,sessionKey):auth;
        const matches=await candidate.passwordMatches(password);
        if(!member||!member.enabled||!matches){if(member)team.security({id:member.id},"login_failed");return send(req,res,401,loginPage("Неверный логин, пароль или код 2FA"));}
        if(!totp.check(member.id,code)){team.security({id:member.id},"login_failed");return send(req,res,401,loginPage("Неверный логин, пароль или код 2FA"));}
        const cookie=store.session(member.id,member.password_hash);
        if(!cookie)return send(req,res,401,loginPage("Доступ изменился"));
        store.logout(req.headers.cookie);team.security({id:member.id},"login");
        return redirect(req,res,"/",{"Set-Cookie":[clearCookie,cookie]});
      }
      if (!(await auth.passwordMatches(password))||!totp.check("admin",code)){team.security({id:"admin"},"login_failed");return send(req,res,401,loginPage("Неверный логин, пароль или код 2FA"));}
      store.logout(req.headers.cookie);team.security({id:"admin"},"login");
      return redirect(req,res,"/",{"Set-Cookie":[auth.cookie(),clearMemberCookie]});
    } finally { inFlight--; }
  }
  const server = http.createServer({requestTimeout:10000,headersTimeout:5000,keepAliveTimeout:5000,maxHeaderSize:8192}, (req,res)=>{
    handler(req,res).catch(err=>{
      console.error("Request failed:",err.code||err.name);
      if (!res.headersSent) {if(String(req.url).startsWith("/api/"))json(req,res,500,{error:"Ошибка сервера"});else send(req,res,500,"Internal server error");}
      else res.destroy();
    });
  });
  server.closeStreams=()=>{for(const res of streams)res.end();};
  return server;
}

async function selfTest() {
  const assert = require("node:assert/strict");
  const vm=require("node:vm");
  const boardHtml=fs.readFileSync(path.join(__dirname,"index.html"),"utf8");
  for(const html of [loginPage(),membersPage(),renderModel(boardHtml)]){
    const scripts=[...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];assert(scripts.length>0);for(const match of scripts)new vm.Script(match[1]);
  }
  const pass = "test only - not a deployment secret";
  const hash = await hashPassword(pass), key = crypto.randomBytes(32).toString("hex");
  let time = Date.now();
  const auth = makeAuth(hash,key,()=>time);
  assert(await auth.passwordMatches(pass));
  assert.equal(await auth.passwordMatches("wrong"),false);
  const cookie = auth.cookie().split(";")[0];
  assert(auth.valid(cookie));
  // Invalidate sessions issued by the previous password-only admin login.
  const oldPayload=time+"."+crypto.randomBytes(16).toString("hex");
  const oldSignature=crypto.createHmac("sha256",Buffer.from(key,"hex")).update("tasksviewer-session-v1:"+hash+":"+oldPayload).digest("hex");
  assert(!auth.valid(COOKIE+"="+oldPayload+"."+oldSignature));
  assert(!auth.valid(cookie.slice(0,-1)+(cookie.endsWith("a")?"b":"a")));
  time += MAX_AGE*1000; assert(!auth.valid(cookie)); time -= MAX_AGE*1000;
  assert(!makeAuth(hash,crypto.randomBytes(32).toString("hex")).valid(cookie));
  const host = "tasks.example.test";
  const store=openStore(":memory:");
  const server = makeServer({auth,host,store,sessionKey:key,boardHtml});
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  function request(route, method="GET", headers={}, body="") {
    return new Promise((resolve,reject)=>{
      const req = http.request({host:"127.0.0.1",port:server.address().port,path:route,method,
        headers:{Host:host,...headers}},res=>{let data="";res.on("data",d=>data+=d);res.on("end",()=>resolve({status:res.statusCode,headers:res.headers,body:data}));});
      req.on("error",reject);req.end(body);
    });
  }
  try {
    let r = await request("/");
    assert.equal(r.status,303); assert.equal(r.headers.location,"/login");
    r = await request("/login"); assert.equal(r.status,200); assert(r.body.includes('name="password"')); assert(/<input[^>]*name="username"[^>]*required/.test(r.body)); assert(!r.body.includes('employee-login')); assert(r.body.includes('<button id="theme-toggle"')); assert(!r.body.includes('id="theme-picker"')); assert(r.body.includes('tasksviewer.theme.v1'));
    const form = {"Content-Type":"application/x-www-form-urlencoded",Origin:"https://"+host};
    r=await request("/api/me","GET",{Cookie:COOKIE+"="+oldPayload+"."+oldSignature});assert.equal(r.status,401);
    const testHeaders={...form,"X-Forwarded-For":"test-required-login"};
    for(const body of ["password="+encodeURIComponent(pass),"username=%20%20&password="+encodeURIComponent(pass),"username=unknown&password="+encodeURIComponent(pass)]){
      r=await request("/api/auth/login","POST",testHeaders,body);assert.equal(r.status,401);assert.equal(r.headers["set-cookie"],undefined);
    }
    r = await request("/api/auth/login","POST",form,"username=admin&password=wrong"); assert.equal(r.status,401);
    r = await request("/api/auth/login","POST",{...form,Origin:"https://evil.example"},"username=admin&password="+encodeURIComponent(pass));assert.equal(r.status,403);
    r = await request("/api/auth/login","POST",form,"username=admin&password="+encodeURIComponent(pass)); assert.equal(r.status,303);
    const set = r.headers["set-cookie"][0]; assert(set.includes("HttpOnly")&&set.includes("Secure")&&set.includes("SameSite=Strict"));
    const adminCookie=set.split(";")[0];
    r = await request("/","GET",{Cookie:adminCookie});assert.equal(r.status,200);assert(r.body.includes("/api/auth/logout"));assert(r.body.includes("function validateState(s)"));assert(!r.body.includes("/* TASKSVIEWER_MODEL */"));assert(!r.body.includes('id="task-assignee"'));
    const jsonHeaders={Cookie:adminCookie,Origin:"https://"+host,"Content-Type":"application/json"};
    const state={version:1,active:null,boards:[{id:"b",title:"Test",columns:[]}]};
    r=await request("/api/workspace?scope=shared");assert.equal(r.status,401);
    r=await request("/api/workspace?scope=shared","POST",jsonHeaders,JSON.stringify({revision:0,state}));assert.equal(r.status,200);assert.equal(JSON.parse(r.body).revision,1);
    r=await request("/api/workspace?scope=shared","POST",jsonHeaders,JSON.stringify({revision:0,state:{version:1,boards:[]}}));assert.equal(r.status,409);
    r=await request("/api/workspace?scope=shared&since=1","GET",{Cookie:adminCookie});assert.equal(r.status,204);
    r=await request("/api/workspace?scope=shared","POST",{...jsonHeaders,Origin:"https://evil.example"},JSON.stringify({revision:1,state}));assert.equal(r.status,403);
    r=await request("/api/members","POST",jsonHeaders,JSON.stringify({login:"reader",name:"Reader",role:"viewer",password:pass}));assert.equal(r.status,201);const member=JSON.parse(r.body).member;
    r=await request("/api/auth/login","POST",{...form,"X-Forwarded-For":"test-member"},"username=reader&password="+encodeURIComponent(pass));assert.equal(r.status,303);
    const memberCookie=r.headers["set-cookie"][1].split(";")[0],memberHeaders={...jsonHeaders,Cookie:memberCookie};
    r=await request("/api/me","GET",{Cookie:memberCookie});assert.equal(JSON.parse(r.body).user.role,"viewer");
    r=await request("/api/workspace?scope=shared","GET",{Cookie:memberCookie});assert.equal(JSON.parse(r.body).state.boards.length,1);
    r=await request("/api/workspace?scope=shared","POST",memberHeaders,JSON.stringify({revision:1,state}));assert.equal(r.status,403);
    r=await request("/api/workspace?scope=personal&actor=admin","GET",{Cookie:memberCookie});assert.equal(r.status,403);
    r=await request("/api/workspace?scope=personal","POST",memberHeaders,JSON.stringify({actor:"admin",revision:0,state}));assert.equal(r.status,403);
    r=await request("/api/workspace?scope=personal","POST",memberHeaders,JSON.stringify({revision:0,state}));assert.equal(r.status,200);
    r=await request("/api/workspace?scope=personal","GET",{Cookie:adminCookie});assert.equal(JSON.parse(r.body).state.boards.length,0);
    r=await request("/api/members","GET",{Cookie:memberCookie});assert.equal(r.status,403);
    r=await request("/members","GET",{Cookie:memberCookie});assert.equal(r.status,403);
    r=await request("/api/members/edit","POST",memberHeaders,JSON.stringify({id:member.id,role:"admin"}));assert.equal(r.status,403);
    r=await request("/api/members/edit","POST",jsonHeaders,JSON.stringify({id:member.id,role:"admin"}));assert.equal(r.status,200);assert.equal(JSON.parse(r.body).member.role,"admin");
    r=await request("/api/me","GET",{Cookie:memberCookie});assert.equal(JSON.parse(r.body).user.role,"admin");
    r=await request("/members","GET",{Cookie:memberCookie});assert.equal(r.status,200);assert(r.body.includes('<option value="admin">Администратор</option>'));
    r=await request("/api/members","GET",{Cookie:memberCookie});assert.equal(r.status,200);
    r=await request("/api/members","POST",memberHeaders,JSON.stringify({login:"manager",name:"Manager",role:"admin",password:pass}));assert.equal(r.status,201);const manager=JSON.parse(r.body).member;
    r=await request("/api/members/edit","POST",memberHeaders,JSON.stringify({id:manager.id,role:"editor"}));assert.equal(r.status,200);
    r=await request("/api/members/edit","POST",memberHeaders,JSON.stringify({id:"admin",enabled:false}));assert.equal(r.status,403);
    r=await request("/api/members/edit","POST",memberHeaders,JSON.stringify({actor:"admin",id:manager.id,role:"admin"}));assert.equal(r.status,403);
    r=await request("/api/members?actor=admin","GET",{Cookie:memberCookie});assert.equal(r.status,403);
    r=await request("/api/workspace?scope=personal&actor=admin","GET",{Cookie:memberCookie});assert.equal(r.status,403);
    r=await request("/api/workspace?scope=shared","POST",memberHeaders,JSON.stringify({revision:1,state:{version:1,boards:[{id:"b",title:"Admin edit",columns:[]}]}}));assert.equal(r.status,200);
    r=await request("/api/members/edit","POST",jsonHeaders,JSON.stringify({id:member.id,role:"viewer"}));assert.equal(r.status,200);
    r=await request("/api/me","GET",{Cookie:memberCookie});assert.equal(JSON.parse(r.body).user.role,"viewer");
    r=await request("/api/members","GET",{Cookie:memberCookie});assert.equal(r.status,403);
    r=await request("/api/members/edit","POST",memberHeaders,JSON.stringify({id:manager.id,role:"admin"}));assert.equal(r.status,403);
    r=await request("/api/workspace?scope=shared","POST",memberHeaders,JSON.stringify({revision:2,state}));assert.equal(r.status,403);
    r=await request("/api/members/edit","POST",jsonHeaders,JSON.stringify({id:member.id,enabled:false}));assert.equal(r.status,200);
    r=await request("/api/me","GET",{Cookie:memberCookie});assert.equal(r.status,401);
    const managerForm={...form,"X-Forwarded-For":"test-2fa"};
    r=await request("/api/auth/login","POST",managerForm,"username=manager&password="+encodeURIComponent(pass));assert.equal(r.status,303);
    const mc=r.headers["set-cookie"][1].split(";")[0],mh={...jsonHeaders,Cookie:mc};
    r=await request("/api/profile/2fa","POST",mh,JSON.stringify({action:"begin",current:pass}));assert.equal(r.status,200);const secret=JSON.parse(r.body).secret;
    r=await request("/api/profile/2fa","POST",mh,JSON.stringify({action:"confirm",code:totpCode(decode32(secret),Math.floor(Date.now()/30000))}));assert.equal(r.status,200);const recovery=JSON.parse(r.body).codes[0];
    r=await request("/api/me","GET",{Cookie:mc});assert.equal(r.status,401);
    r=await request("/api/auth/login","POST",managerForm,"username=manager&password="+encodeURIComponent(pass));assert.equal(r.status,401);
    r=await request("/api/auth/login","POST",managerForm,"username=manager&password="+encodeURIComponent(pass)+"&otp="+encodeURIComponent(recovery));assert.equal(r.status,303);
    r=await request("/api/auth/login","POST",managerForm,"username=manager&password="+encodeURIComponent(pass)+"&otp="+encodeURIComponent(recovery));assert.equal(r.status,401);
    r = await request("/api/auth/logout","POST",{Origin:"https://"+host,Cookie:set.split(";")[0]});assert.equal(r.status,303);assert(r.headers["set-cookie"][0].includes("Max-Age=0"));
    r = await request("/");assert.equal(r.status,303);
    for(let i=0;i<6;i++)assert.equal((await request("/api/auth/login","POST",form,"username=admin&password=wrong")).status,401);
    assert.equal((await request("/api/auth/login","POST",form,"username=admin&password=wrong")).status,429);
    console.log("Password, session, expiry, tamper, origin, HTTP login/logout and rate-limit tests passed");
  } finally { await new Promise(resolve=>server.close(resolve)); store.close(); }
  sqliteTest();
}

async function main() {
  if (process.argv[2] === "--self-test") return selfTest();
  if(process.argv[2]==="--reset-2fa"){
    if(process.getuid?.()!==0)throw Error("Run only as VPS root with TasksViewer stopped");
    const login=normalizeLogin(process.argv[3]),filename=process.argv[4];
    if(!login||!filename||!fs.existsSync(filename))throw Error("Use --reset-2fa LOGIN EXISTING_DATABASE_PATH");
    const store=openStore(filename);
    try{const id=login==="admin"?"admin":store.memberByLogin(login)?.id;if(!id)throw Error("Account not found");resetTotp(store.db,id);teamStore(store).security({id:"vps-root"},"2fa_reset",id);console.log("2FA reset; previous sessions revoked.");}finally{store.close()}
    return;
  }
  if (process.argv[2] === "--init-password") {
    const chunks = [];
    let size = 0;
    for await(const chunk of process.stdin) { size += chunk.length; if(size>1024)throw Error("Password too long"); chunks.push(chunk); }
    const password = Buffer.concat(chunks).toString("utf8");
    if(Array.from(password).length<8)throw Error("Use at least 8 characters");
    console.log("TASKSVIEWER_PASSWORD_HASH=" + await hashPassword(password));
    console.log("TASKSVIEWER_SESSION_KEY=" + crypto.randomBytes(32).toString("hex"));
    return;
  }
  const host = String(process.env.TASKSVIEWER_HOST || "").toLowerCase();
  if(!/^[a-z0-9.-]+$/.test(host))throw Error("TASKSVIEWER_HOST must be an HTTPS DNS hostname");
  const port = Number(process.env.TASKSVIEWER_PORT || "18081");
  if(!Number.isInteger(port)||port<1024||port>65535)throw Error("Invalid port");
  const auth = makeAuth(process.env.TASKSVIEWER_PASSWORD_HASH,process.env.TASKSVIEWER_SESSION_KEY);
  const filename=process.env.TASKSVIEWER_DB_PATH||(process.env.STATE_DIRECTORY?path.join(process.env.STATE_DIRECTORY,"tasksviewer.sqlite"):"");
  if(!filename)throw Error("Set TASKSVIEWER_DB_PATH or systemd StateDirectory=tasksviewer");
  const store=openStore(filename);
  const server = makeServer({auth,host,store,sessionKey:process.env.TASKSVIEWER_SESSION_KEY,boardHtml:fs.readFileSync(path.join(__dirname,"index.html"),"utf8")});
  const shutdown=()=>{server.closeStreams();server.close(()=>{store.close();process.exit(0)});};
  process.once("SIGTERM",shutdown);process.once("SIGINT",shutdown);
  server.listen(port,"127.0.0.1",()=>console.log("TasksViewer listening on loopback port "+port));
}
main().catch(err=>{console.error(err.message);process.exitCode=1;});
