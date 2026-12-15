"use strict";
const assert=require("node:assert/strict"),fs=require("node:fs"),os=require("node:os"),path=require("node:path"),http=require("node:http"),https=require("node:https"),net=require("node:net"),crypto=require("node:crypto");
const {spawn,execFileSync}=require("node:child_process");
const {chromium}=require("playwright");
const root=path.join(__dirname,".."),dir=fs.mkdtempSync(path.join(os.tmpdir(),"tasksviewer-browser-"));
const password="Browser-test-password-2026",host="tasksviewer.test";
let backend,proxy,browser,base;
const sockets=new Set(),logs=[];
function listen(server){return new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",()=>resolve(server.address().port))})}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function waitReady(port){
  for(let i=0;i<60;i++){
    try{const status=await new Promise((resolve,reject)=>{const req=http.get({hostname:"127.0.0.1",port,path:"/api/me",headers:{Host:host}},res=>{res.resume();resolve(res.statusCode)});req.on("error",reject);req.setTimeout(1000,()=>req.destroy(Error("Health timeout")))});if(status===401)return;if(i===59)logs.push("Health HTTP "+status)}catch(e){if(i===59)logs.push(e.message)}
    if(backend.exitCode!==null)throw Error("Server failed: "+logs.join(""));
    await sleep(200)
  }
  throw Error("Server did not start: "+logs.join(""))
}
async function login(username){
  const context=await browser.newContext({ignoreHTTPSErrors:true,serviceWorkers:"block"}),page=await context.newPage(),errors=[];
  page.on("pageerror",error=>errors.push(error.message));
  await page.goto(base+"/login");
  await page.locator("#username").fill(username);await page.locator("#password").fill(password);
  await page.getByRole("button",{name:"Войти",exact:true}).click();
  await page.waitForURL(base+"/");
  await synced(page);
  return {context,page,errors}
}
async function synced(page){await page.locator("#sync-status").filter({hasText:/^Сохранено$/}).waitFor({state:"visible",timeout:20000})}
async function post(page,url,body){const r=await page.request.post(base+url,{headers:{Origin:base,"Content-Type":"application/json"},data:body});return {status:r.status(),data:await r.json()}}
(async()=>{
  execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-keyout",path.join(dir,"key.pem"),"-out",path.join(dir,"cert.pem"),"-subj","/CN=localhost","-days","1"],{stdio:"ignore"});
  const temp=net.createServer(),port=await listen(temp);await new Promise(r=>temp.close(r));
  const salt=crypto.randomBytes(16),hash="scrypt:"+salt.toString("hex")+":"+crypto.scryptSync(password,salt,64).toString("hex");
  backend=spawn(process.execPath,[path.join(root,"server.cjs")],{env:{...process.env,TASKSVIEWER_HOST:host,TASKSVIEWER_PORT:String(port),TASKSVIEWER_DB_PATH:path.join(dir,"db.sqlite"),TASKSVIEWER_PASSWORD_HASH:hash,TASKSVIEWER_SESSION_KEY:crypto.randomBytes(32).toString("hex")},stdio:["ignore","pipe","pipe"]});
  backend.stdout.on("data",x=>logs.push(x.toString()));backend.stderr.on("data",x=>logs.push(x.toString()));
  await waitReady(port);
  proxy=https.createServer({key:fs.readFileSync(path.join(dir,"key.pem")),cert:fs.readFileSync(path.join(dir,"cert.pem"))},(req,res)=>{
    const headers={...req.headers,host};
    if(headers.origin===base)headers.origin="https://"+host;
    const upstream=http.request({hostname:"127.0.0.1",port,path:req.url,method:req.method,headers},r=>{res.writeHead(r.statusCode,r.headers);r.pipe(res);res.on("close",()=>r.destroy())});
    upstream.on("error",()=>{if(!res.headersSent)res.writeHead(502);res.end()});req.pipe(upstream);res.on("close",()=>upstream.destroy())
  });
  proxy.on("connection",s=>{sockets.add(s);s.on("close",()=>sockets.delete(s))});
  base="https://127.0.0.1:"+await listen(proxy);
  browser=await chromium.launch({headless:true});
  const admin=await login("admin"),p=admin.page;
  await p.setViewportSize({width:1440,height:900});
  const initialTheme=await p.locator("html").getAttribute("data-theme");
  await p.locator("#theme-toggle").click();
  const nextTheme=await p.locator("html").getAttribute("data-theme");assert.notEqual(initialTheme,nextTheme);
  await p.reload();await synced(p);assert.equal(await p.locator("html").getAttribute("data-theme"),nextTheme);
  await p.locator("#theme-toggle").click();
  await p.locator("#top-actions summary").click();assert(await p.locator("#export").isVisible());
  await p.keyboard.press("Escape");assert.equal(await p.locator("#export").isVisible(),false);
  const alice=await post(p,"/api/members",{login:"alice",name:"Alice",role:"editor",password});assert.equal(alice.status,201);
  const bob=await post(p,"/api/members",{login:"bob",name:"Bob",role:"viewer",password});assert.equal(bob.status,201);
  await p.reload();await synced(p);
  p.once("dialog",d=>d.accept("Closed board"));
  await p.locator("#new-board").click();await p.locator("#board-header h1").filter({hasText:"Closed board"}).waitFor();await synced(p);
  await p.locator(".add-card").first().click();assert.equal(await p.locator("#task-assignee").count(),0);assert.equal(await p.locator("#previous-assignee").isVisible(),false);await p.locator("#task-title").fill("Alice task");await p.locator("#task-person").selectOption(alice.data.member.id);await p.locator("#task-due").fill(new Date().toISOString().slice(0,10));
  await p.locator("#comment-input").fill("Initial comment");await p.locator("#add-comment").click();await p.locator("#task-form button[type=submit]").click();
  await p.locator(".task-title").filter({hasText:"Alice task"}).waitFor();await synced(p);
  await p.locator(".task-title").filter({hasText:"Alice task"}).click();
  await p.locator("#task-creator").filter({hasText:"Администратор"}).waitFor();
  await p.locator("#file-upload").setInputFiles({name:"report.txt",mimeType:"text/plain",buffer:Buffer.from("Test attachment")});
  await p.locator("#upload-file").click();await p.locator("#task-files a").filter({hasText:"report.txt"}).waitFor();
  const file=await p.locator("#task-files a").getAttribute("href");
  await p.locator("#close-dialog").click();
  await p.getByRole("button",{name:"Доступ",exact:true}).click();
  await p.locator("#overview-content > select").selectOption("restricted");
  await p.locator("#overview-content .access-row").filter({hasText:"Alice"}).locator("select").selectOption("editor");
  p.once("dialog",d=>d.accept());
  await p.getByRole("button",{name:"Сохранить права",exact:true}).click();
  await p.locator("#overview-page").waitFor({state:"hidden"});await synced(p);
  const editor=await login("alice");
  await editor.page.locator("#boards button").filter({hasText:"Closed board"}).waitFor();
  await editor.page.getByRole("button",{name:"Мои задачи",exact:true}).click();
  await editor.page.locator("#overview-content button").filter({hasText:"Alice task"}).waitFor();
  assert.equal(await editor.page.locator("#board-page").isVisible(),false);
  assert.equal(await editor.page.getByRole("button",{name:"Мои задачи",exact:true}).getAttribute("aria-current"),"page");
  await editor.page.locator("#boards button").filter({hasText:"Closed board"}).click();
  assert(await editor.page.locator("#board-page").isVisible());
  assert.equal(await editor.page.locator("#overview-page").isVisible(),false);
  await editor.page.getByRole("button",{name:"Календарь",exact:true}).click();
  await editor.page.locator(".calendar-grid").waitFor();
  await editor.page.locator("#overview-close").click();
  const viewer=await login("bob");
  assert.equal(await viewer.page.locator("#boards button").count(),0);
  const fileURL=new URL(file,base);fileURL.searchParams.delete("actor");const fileStatus=(await viewer.page.request.get(fileURL.toString())).status();assert.equal(fileStatus,404);
  const visible=await (await viewer.page.request.get(base+"/api/overview")).json();assert.equal(visible.tasks.length,0);
  await p.locator(".task-title").filter({hasText:"Alice task"}).click();p.once("dialog",d=>d.accept());await p.locator("#delete-task").click();
  await p.locator(".task-title").filter({hasText:"Alice task"}).waitFor({state:"detached"});await synced(p);
  await p.getByRole("button",{name:"Архив и корзина",exact:true}).click();await p.locator("#overview-content button").filter({hasText:"Alice task"}).click();
  await p.locator("#task-dialog").waitFor();p.once("dialog",d=>d.accept());await p.locator("#delete-task").click();await synced(p);
  await p.locator(".task-title").filter({hasText:"Alice task"}).waitFor();
  // Legacy text names must survive unrelated edits, but selecting an account
  // removes the duplicate name and unassigning must not resurrect it.
  const workspaceURL=base+"/api/workspace?scope=shared";
  const old=await (await p.request.get(workspaceURL)).json();
  const next=JSON.parse(JSON.stringify(old.state));
  const card={...next.boards[0].columns[0].cards[0],id:crypto.randomUUID(),title:"Historical task",assignee:"Legacy person",assigneeId:"",comments:[],checklist:[],collaborators:[],watchers:[],dependsOn:[],parentId:""};
  next.boards[0].columns[0].cards.push(card);
  assert.equal((await post(p,"/api/workspace?scope=shared",{revision:old.revision,state:next,base:old.state})).status,200);
  await p.reload();await synced(p);
  const historical=p.locator(".task-title").filter({hasText:"Historical task"});
  await historical.click();
  assert.equal(await p.locator("#task-assignee").count(),0);
  assert(await p.locator("#previous-assignee").isVisible());
  assert((await p.locator("#previous-assignee").textContent()).includes("Legacy person"));
  await p.locator("#task-form button[type=submit]").click();await synced(p);
  const savedCard=async()=>{const result=await (await p.request.get(workspaceURL)).json();return result.state.boards.flatMap(b=>b.columns.flatMap(c=>c.cards)).find(t=>t.id===card.id)};
  assert.equal((await savedCard()).assignee,"Legacy person");
  await historical.click();await p.locator("#task-person").selectOption(alice.data.member.id);
  assert.equal(await p.locator("#previous-assignee").isVisible(),false);
  await p.locator("#task-form button[type=submit]").click();await synced(p);
  assert.equal((await savedCard()).assigneeId,alice.data.member.id);assert.equal((await savedCard()).assignee,"");
  await historical.click();await p.locator("#task-person").selectOption("");
  await p.locator("#task-form button[type=submit]").click();await synced(p);
  assert.equal((await savedCard()).assigneeId,"");assert.equal((await savedCard()).assignee,"");
  await editor.page.setViewportSize({width:390,height:844});
  const mobileWidth=await editor.page.locator("body").evaluate(node=>node.scrollWidth);
  assert(mobileWidth<=391,"Unexpected horizontal page overflow: "+mobileWidth);
  await editor.page.locator("#boards button").filter({hasText:"Closed board"}).click();
  await editor.page.locator(".task-title").filter({hasText:"Alice task"}).click();
  assert(await editor.page.locator("#task-title").isVisible());
  await editor.page.locator("#task-planning-extra summary").click();
  assert(await editor.page.locator("#task-estimate").isVisible());
  await editor.page.locator("#close-dialog").click();
  assert.deepEqual([...admin.errors,...editor.errors,...viewer.errors],[]);
  console.log("Chromium: login, assignment, comments, attachment, restricted board, My Tasks, calendar and archive passed");
})().catch(error=>{console.error(error);console.error(logs.join(""));process.exitCode=1}).finally(async()=>{
  if(browser)await browser.close();
  for(const socket of sockets)socket.destroy();if(proxy)await new Promise(r=>proxy.close(r));
  if(backend&&backend.exitCode===null){backend.kill("SIGTERM");await Promise.race([new Promise(r=>backend.once("exit",r)),sleep(3000)]);if(backend.exitCode===null)backend.kill("SIGKILL")}
  fs.rmSync(dir,{recursive:true,force:true})
});
