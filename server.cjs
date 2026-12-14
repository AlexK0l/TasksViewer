"use strict";
// Server-side password gate modeled on RegionalResearch. No npm dependencies.
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { promisify } = require("node:util");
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
    .update("tasksviewer-session-v1:" + hash + ":" + payload).digest("hex");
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
    ':root{color-scheme:light;font-family:system-ui,sans-serif;--bg:#eef2f8;--panel:#fff;--text:#172b4d;--muted:#64748b;--line:#cbd5e1;--error:#b42318;--blue:#2563eb}'+
    ':root[data-theme="dark"]{color-scheme:dark;--bg:#101720;--panel:#182334;--text:#e7edf6;--muted:#b3c2d4;--line:#52637a;--error:#ffb8bf;--blue:#2563eb}'+
    '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);padding:20px}main{width:min(420px,100%);background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:32px;box-shadow:0 12px 40px #0f172a15}'+
    '.mark{display:grid;grid-template-columns:repeat(2,1fr);gap:5px;width:42px;height:42px;padding:9px;border-radius:11px;background:var(--blue)}.mark i{background:white;border-radius:3px}.mark i+i{height:65%}h1{font-size:26px;margin:18px 0 8px}p{color:var(--muted);line-height:1.55}label{display:block;font-weight:650;margin:24px 0 8px}input,button{width:100%;font:inherit;border-radius:9px;padding:12px}input{border:1px solid var(--line);background:var(--panel);color:var(--text)}button{margin-top:16px;background:var(--blue);color:white;border:0;font-weight:650;cursor:pointer}input:focus-visible,button:focus-visible{outline:3px solid #93c5fd;outline-offset:3px}.error{color:var(--error);min-height:1.4em;font-size:14px}.login-theme{display:flex;justify-content:flex-end;margin-bottom:20px}.theme-toggle{display:inline-flex;align-items:center;justify-content:center;flex:0 0 auto;width:40px;height:40px;padding:0;border:1px solid var(--line);border-radius:9px;cursor:pointer;background:var(--panel)}.theme-toggle svg{display:block;flex-shrink:0}.theme-toggle .theme-sun{display:none}:root[data-theme="dark"] .theme-toggle .theme-moon{display:none}:root[data-theme="dark"] .theme-toggle .theme-sun{display:block}.theme-toggle{color:var(--text);margin:0}.theme-toggle:hover{background:var(--bg)}</style></head>'+
    '<body><main>' + THEME_BUTTON + '<div class="mark" aria-hidden="true"><i></i><i></i></div><h1>TasksViewer</h1><p>Введите пароль доступа. Вход на этом устройстве сохранится на 30 дней.</p><form action="/api/auth/login" method="post"><label for="password">Пароль доступа</label><input id="password" name="password" type="password" maxlength="1024" autocomplete="current-password" required autofocus><button type="submit">Войти</button></form><p class="error" role="alert">'+error+'</p></main></body></html>';
}

function makeServer({auth, host, boardHtml}) {
  const marker = '<button id="export"';
  if (!boardHtml.includes(marker)) throw Error("Board toolbar marker not found");
  const board = boardHtml.replace(marker, '<form method="post" action="/api/auth/logout" style="margin:0"><button class="ghost" type="submit">Выйти</button></form>' + marker);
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
      "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      ...extra
    });
    res.end(req.method === "HEAD" ? undefined : body);
  }
  function redirect(req, res, to, extra = {}) {
    send(req, res, 303, "", {Location: to, ...extra});
  }
  async function handler(req, res) {
    if (String(req.headers.host || "").toLowerCase() !== host) return send(req,res,400,"Bad host");
    const route = (req.url || "").split("?")[0];
    const valid = auth.valid(req.headers.cookie);
    if (req.method === "GET" || req.method === "HEAD") {
      if (route === "/login") return valid ? redirect(req,res,"/") : send(req,res,200,loginPage());
      if (route === "/" || route === "/index.html") {
        return valid ? send(req,res,200,board) : redirect(req,res,"/login");
      }
      return send(req,res,404,"Not found");
    }
    if (req.method !== "POST" || !["/api/auth/login","/api/auth/logout"].includes(route)) {
      return send(req,res,405,"Method not allowed");
    }
    if (req.headers.origin !== origin) return send(req,res,403,"Forbidden");
    if (route === "/api/auth/logout") return redirect(req,res,"/login",{"Set-Cookie":clearCookie});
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
      const password = new URLSearchParams(Buffer.concat(chunks).toString("utf8")).get("password");
      if (!(await auth.passwordMatches(password))) return send(req,res,401,loginPage("Неверный пароль"));
      return redirect(req,res,"/",{"Set-Cookie":auth.cookie()});
    } finally { inFlight--; }
  }
  const server = http.createServer({requestTimeout:10000,headersTimeout:5000,keepAliveTimeout:5000,maxHeaderSize:8192}, (req,res)=>{
    handler(req,res).catch(()=>{
      if (!res.headersSent) send(req,res,500,"Internal server error");
      else res.destroy();
    });
  });
  return server;
}

async function selfTest() {
  const assert = require("node:assert/strict");
  const pass = "test only - not a deployment secret";
  const hash = await hashPassword(pass), key = crypto.randomBytes(32).toString("hex");
  let time = Date.now();
  const auth = makeAuth(hash,key,()=>time);
  assert(await auth.passwordMatches(pass));
  assert.equal(await auth.passwordMatches("wrong"),false);
  const cookie = auth.cookie().split(";")[0];
  assert(auth.valid(cookie));
  assert(!auth.valid(cookie.slice(0,-1)+(cookie.endsWith("a")?"b":"a")));
  time += MAX_AGE*1000; assert(!auth.valid(cookie)); time -= MAX_AGE*1000;
  assert(!makeAuth(hash,crypto.randomBytes(32).toString("hex")).valid(cookie));
  const host = "tasks.example.test";
  const server = makeServer({auth,host,boardHtml:'<!doctype html><button id="export">Export</button>'});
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
    r = await request("/login"); assert.equal(r.status,200); assert(r.body.includes('name="password"')); assert(r.body.includes('<button id="theme-toggle"')); assert(!r.body.includes('id="theme-picker"')); assert(r.body.includes('tasksviewer.theme.v1'));
    const form = {"Content-Type":"application/x-www-form-urlencoded",Origin:"https://"+host};
    r = await request("/api/auth/login","POST",form,"password=wrong"); assert.equal(r.status,401);
    r = await request("/api/auth/login","POST",{...form,Origin:"https://evil.example"},"password="+encodeURIComponent(pass));assert.equal(r.status,403);
    r = await request("/api/auth/login","POST",form,"password="+encodeURIComponent(pass)); assert.equal(r.status,303);
    const set = r.headers["set-cookie"][0]; assert(set.includes("HttpOnly")&&set.includes("Secure")&&set.includes("SameSite=Strict"));
    r = await request("/","GET",{Cookie:set.split(";")[0]});assert.equal(r.status,200);assert(r.body.includes("/api/auth/logout"));
    r = await request("/api/auth/logout","POST",{Origin:"https://"+host,Cookie:set.split(";")[0]});assert.equal(r.status,303);assert(r.headers["set-cookie"][0].includes("Max-Age=0"));
    r = await request("/");assert.equal(r.status,303);
    for(let i=0;i<6;i++)assert.equal((await request("/api/auth/login","POST",form,"password=wrong")).status,401);
    assert.equal((await request("/api/auth/login","POST",form,"password=wrong")).status,429);
    console.log("Password, session, expiry, tamper, origin, HTTP login/logout and rate-limit tests passed");
  } finally { await new Promise(resolve=>server.close(resolve)); }
}

async function main() {
  if (process.argv[2] === "--self-test") return selfTest();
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
  const server = makeServer({auth,host,boardHtml:fs.readFileSync(path.join(__dirname,"index.html"),"utf8")});
  server.listen(port,"127.0.0.1",()=>console.log("TasksViewer listening on loopback port "+port));
}
main().catch(err=>{console.error(err.message);process.exitCode=1;});
