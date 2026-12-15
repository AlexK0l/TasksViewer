"use strict";
const assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path"),vm=require("node:vm");
const {renderModel}=require("../team.cjs");
const html=renderModel(fs.readFileSync(path.join(__dirname,"..","index.html"),"utf8"));
const script=[...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].at(-1)[1];
function storage(){const m=new Map();return {getItem:k=>m.get(k)??null,setItem:(k,v)=>m.set(k,v),removeItem:k=>m.delete(k)}}
function browser({local=storage(),session=storage(),server,serverPage=true}){
  const node=()=>({dataset:{},style:{},classList:{add(){},remove(){}},children:[],childNodes:[],value:"",hidden:false,disabled:false,
    append(...items){this.children.push(...items);this.childNodes=this.children},replaceChildren(...items){this.children=items;this.childNodes=items},setAttribute(){},addEventListener(){},focus(){},click(){this.onclick?.()},contains(){return false},scrollLeft:0});
  const nodes=new Map();
  const document={documentElement:{dataset:serverPage?{server:"1"}:{}},getElementById(id){if(!nodes.has(id))nodes.set(id,node());return nodes.get(id)},
    createElement:()=>node(),createTextNode:t=>t,querySelectorAll:()=>[],addEventListener(){},body:node()};
  let title="New board";
  const window={addEventListener(){}};
  const fetch=async (url,options)=>{
    if(server.offline)throw Error("offline");
    const u=new URL(url,"https://test.example");
    const reply=(status,data)=>({status,ok:status>=200&&status<300,json:async()=>data});
    if(u.pathname==="/api/me")return reply(200,{user:server.user});
    const scope=u.searchParams.get("scope");
    assert.equal(u.searchParams.get("actor"),server.user.id);
    const space=server.spaces[scope];
    const result=()=>({team:true,revision:space.revision,state:JSON.parse(JSON.stringify(space.state)),permissions:Object.fromEntries(space.state.boards.map(b=>[b.id,scope==="shared"&&server.user.role==="viewer"?"viewer":"editor"])),directory:[{id:"admin",name:"Admin",enabled:true},{id:"alice",name:"Alice",enabled:true}]});
    if(options.method==="POST"){
      const d=JSON.parse(options.body);
      assert.equal(d.actor,server.user.id);
      if(scope==="shared"&&server.user.role==="viewer")return reply(403,{error:"read-only"});
      const same=JSON.stringify(d.state)===JSON.stringify(space.state);
      if(d.revision!==space.revision&&!same)return reply(409,{error:"conflict"});
      if(!same){space.revision++;space.state=d.state}
      return reply(200,result());
    }
    if(u.searchParams.get("since")===String(space.revision))return reply(204);
    return reply(200,result());
  };
  const ctx=vm.createContext({document,window,localStorage:local,sessionStorage:session,fetch,
    setTimeout:()=>0,clearTimeout(){},setInterval:()=>0,AbortController,Blob,URL,console,
    prompt:()=>title,confirm:()=>true,location:{assign(){}},crypto:require("node:crypto").webcrypto});
  vm.runInContext(script+"\n;globalThis.testAPI={boot,tick,flush,loadScope,newBoard,appendImported,dirty,writable,readTaskExtras,makeCard,assigneeName,inspect:()=>({state,revision,scope,me,loaded,loading,sending,conflict,authLost,pending,generation,acknowledged})};",ctx);
  return {api:ctx.testAPI,nodes,local,session,title:v=>title=v};
}
async function settle(app,condition){
  for(let i=0;i<100;i++){if(condition(app.api.inspect()))return;await Promise.resolve()}
  throw Error("Did not settle: "+JSON.stringify(app.api.inspect()));
}
function empty(){return {revision:0,state:{version:1,active:null,boards:[]}}}
(async()=>{
  const server={user:{id:"admin",name:"Admin",role:"admin"},spaces:{shared:empty(),personal:empty()},offline:false};
  const local=storage(),session=storage();
  local.setItem("tasksviewer.v1",JSON.stringify({version:1,active:"old",boards:[{id:"old",title:"Old local",columns:[]}]}));
  const oldSnapshot=local.getItem("tasksviewer.v1");
  const standalone=browser({local,session,server,serverPage:false});
  assert.equal(standalone.api.inspect().state.boards.length,0);assert.equal(standalone.api.writable(),false);assert.equal(local.getItem("tasksviewer.v1"),oldSnapshot);
  let app=browser({local,session,server});
  await settle(app,s=>s.loaded&&!s.loading);
  assert.equal(app.api.inspect().state.boards.length,0);
  assert.equal(app.nodes.get("legacy-import").hidden,false);
  assert(!html.includes('id="task-assignee"'));
  const historic={...app.api.makeCard("Historic"),assignee:"Old name"};
  const person=app.nodes.get("task-person");person.value="";
  assert.equal(app.api.readTaskExtras(historic,{done:false}).assignee,"Old name");
  person.value="alice";const assigned=app.api.readTaskExtras(historic,{done:false});
  assert.equal(assigned.assigneeId,"alice");assert.equal(assigned.assignee,"");assert.equal(app.api.assigneeName(assigned),"Alice");
  person.value="";assert.equal(app.api.readTaskExtras({...historic,...assigned},{done:false}).assignee,"");
  app.nodes.get("legacy-import").click();
  await settle(app,s=>!s.sending&&!app.api.dirty());
  assert.equal(server.spaces.shared.state.boards[0].title,"Old local");
  assert.equal(local.getItem("tasksviewer.v1"),oldSnapshot);
  app.title("Shared task board");app.api.newBoard();
  await settle(app,s=>!s.sending&&!app.api.dirty());
  assert.equal(server.spaces.shared.state.boards.length,2);
  // A concurrent edit must not be overwritten.
  server.spaces.shared.revision++;server.spaces.shared.state.boards.push({id:"external",title:"Concurrent",columns:[]});
  app.title("Local conflict");app.api.newBoard();
  await settle(app,s=>s.conflict&&!s.sending);
  assert(app.api.dirty());assert(!server.spaces.shared.state.boards.some(b=>b.title==="Local conflict"));
  assert(app.api.inspect().state.boards.some(b=>b.title==="Local conflict"));
  await app.api.loadScope("shared",{discard:true});assert(!app.api.dirty());assert.equal(app.api.inspect().state.boards.length,3);
  // Retry a network failure and recover an unsent board on reload.
  server.offline=true;app.title("Offline draft");app.api.newBoard();
  await settle(app,s=>!s.sending&&app.api.dirty());
  assert(session.getItem("tasksviewer.unsent.v2.admin.shared"));
  server.offline=false;app=browser({local,session,server});
  await settle(app,s=>s.loaded&&!s.loading&&!s.sending&&!app.api.dirty());
  assert(server.spaces.shared.state.boards.some(b=>b.title==="Offline draft"));
  // Viewers cannot write shared space, but their own personal space is editable.
  server.user={id:"admin",name:"Admin",role:"viewer"};
  await app.api.tick();assert.equal(app.api.writable(),false);
  app.title("Forbidden");app.api.newBoard();assert(!app.api.dirty());
  await app.api.loadScope("personal");assert.equal(app.api.writable(),true);
  app.title("Personal board");app.api.newBoard();
  await settle(app,s=>!s.sending&&!app.api.dirty());
  assert.equal(server.spaces.personal.state.boards[0].title,"Personal board");
  assert(!server.spaces.shared.state.boards.some(b=>b.title==="Personal board"));
  console.log("Browser sync model: server-only startup, legacy recovery, account assignment, server saving, conflicts, offline recovery, read-only and private space passed");
})().catch(e=>{console.error(e);process.exitCode=1});
