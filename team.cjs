"use strict";
const crypto=require("node:crypto");
const {validateState,workspaceScope,mayWrite,MAX_STATE_BYTES}=require("./workspace.cjs");
const MAX_FILE=5*1024*1024,MAX_FILES_TOTAL=100*1024*1024;
const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const byId=items=>new Map(items.map(x=>[x.id,x]));
const clean=s=>{const x=validateState(s);x.active=null;return x;};
function failure(message,status=400){const e=Error(message);e.status=status;throw e;}
// Three-way merge: concurrent edits to different cards can coexist. Conflicting
// edits to the same card or column/card ordering are rejected, never overwritten.
function mergeValue(base,current,next){
  if(eq(next,base))return current;
  if(eq(current,base)||eq(current,next))return next;
  failure("Одновременное изменение одного объекта",409);
}
function mergeBoard(base,current,next){
  if(eq(next,base))return current;
  if(eq(current,base)||eq(current,next))return next;
  if(!base||!current||!next)failure("Доска одновременно изменена или удалена",409);
  const structure=b=>b.columns.map(({id,title,done})=>({id,title,done}));
  const index=b=>new Map(b.columns.flatMap(c=>c.cards.map(card=>[card.id,{column:c.id,card}])));
  const orders=b=>new Map(b.columns.map(c=>[c.id,c.cards.map(t=>t.id)]));
  const columns=mergeValue(structure(base),structure(current),structure(next));
  const a=index(base),b=index(current),c=index(next),merged=new Map();
  for(const id of new Set([...a.keys(),...b.keys(),...c.keys()])){
    const value=mergeValue(a.get(id),b.get(id),c.get(id));if(value)merged.set(id,value);
  }
  const ao=orders(base),bo=orders(current),co=orders(next),seen=new Set();
  const result={id:base.id,title:mergeValue(base.title,current.title,next.title),
    department:mergeValue(base.department,current.department,next.department),
    archived:mergeValue(base.archived,current.archived,next.archived),
    columns:columns.map(col=>({...col,cards:mergeValue(ao.get(col.id)||[],bo.get(col.id)||[],co.get(col.id)||[]).map(id=>{
      const item=merged.get(id);if(!item||item.column!==col.id||seen.has(id))failure("Конфликт порядка карточек",409);
      seen.add(id);return item.card;
    })}))};
  if(seen.size!==merged.size)failure("Конфликт перемещения карточек",409);
  return result;
}
function mergeVisible(base,current,next){
  const a=byId(base.boards),b=byId(current.boards),c=byId(next.boards),out=new Map(b);
  for(const id of new Set([...a.keys(),...c.keys()])){
    if(eq(a.get(id),c.get(id)))continue;
    const merged=mergeBoard(a.get(id),b.get(id),c.get(id));
    if(merged)out.set(id,merged);else out.delete(id);
  }
  return {version:1,active:null,boards:[...out.values()]};
}
function teamStore(store){
  const db=store.db;
  db.exec("CREATE TABLE IF NOT EXISTS tv_access (board TEXT PRIMARY KEY, restricted INTEGER NOT NULL, rules TEXT NOT NULL);"+
    "CREATE TABLE IF NOT EXISTS tv_events (id INTEGER PRIMARY KEY, scope TEXT NOT NULL, board TEXT NOT NULL, card TEXT NOT NULL, actor TEXT NOT NULL, actor_name TEXT NOT NULL, action TEXT NOT NULL, title TEXT NOT NULL, created TEXT NOT NULL);"+
    "CREATE INDEX IF NOT EXISTS tv_events_scope_board ON tv_events(scope,board,id DESC);"+
    "CREATE TABLE IF NOT EXISTS tv_notices (id INTEGER PRIMARY KEY, recipient TEXT NOT NULL, scope TEXT NOT NULL, board TEXT NOT NULL, card TEXT NOT NULL, message TEXT NOT NULL, created TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0);"+
    "CREATE INDEX IF NOT EXISTS tv_notices_recipient ON tv_notices(recipient,seen,id DESC);"+
    "CREATE TABLE IF NOT EXISTS tv_authors (scope TEXT NOT NULL, board TEXT NOT NULL, card TEXT NOT NULL, comment TEXT NOT NULL, actor TEXT NOT NULL, actor_name TEXT NOT NULL, created TEXT NOT NULL, PRIMARY KEY(scope,board,card,comment));"+
    "CREATE TABLE IF NOT EXISTS tv_files (id TEXT PRIMARY KEY, scope TEXT NOT NULL, board TEXT NOT NULL, card TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, content BLOB NOT NULL, actor TEXT NOT NULL, actor_name TEXT NOT NULL, created TEXT NOT NULL);"+
    "CREATE INDEX IF NOT EXISTS tv_files_card ON tv_files(scope,board,card);"+
    "CREATE TABLE IF NOT EXISTS tv_security (id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, created TEXT NOT NULL);");
  const now=()=>new Date().toISOString();
  const scopeName=(user,requested)=>workspaceScope(user,requested);
  const directory=()=>[{id:"admin",name:"Администратор",enabled:true},...store.listMembers().map(({id,name,enabled})=>({id,name,enabled}))];
  const getACL=db.prepare("SELECT restricted,rules FROM tv_access WHERE board=?");
  const acl=id=>{const r=getACL.get(id);return r?{restricted:!!r.restricted,rules:JSON.parse(r.rules)}:{restricted:false,rules:[]};};
  function permission(user,requested,id){
    if(requested==="personal"||user.role==="admin")return "editor";
    const a=acl(id);if(!a.restricted)return user.role==="viewer"?"viewer":"editor";
    const rule=a.rules.find(x=>x.id===user.id);return rule?(user.role==="viewer"?"viewer":rule.role):null;
  }
  function visible(user,requested,state){
    const boards=state.boards.filter(b=>permission(user,requested,b.id));
    return {version:1,active:boards[0]?.id||null,boards};
  }
  function read(user,requested){
    const r=store.read(scopeName(user,requested)),state=visible(user,requested,clean(r.state));
    return {...r,state,team:true,permissions:Object.fromEntries(state.boards.map(b=>[b.id,permission(user,requested,b.id)])),directory:directory()};
  }
  const eventSQL=db.prepare("INSERT INTO tv_events(scope,board,card,actor,actor_name,action,title,created) VALUES(?,?,?,?,?,?,?,?)");
  const authorSQL=db.prepare("INSERT OR IGNORE INTO tv_authors VALUES(?,?,?,?,?,?,?)");
  const noticeSQL=db.prepare("INSERT INTO tv_notices(recipient,scope,board,card,message,created) VALUES(?,?,?,?,?,?)");
  function event(user,scope,board,card,action,title){
    eventSQL.run(scope,board,card,user.id,user.name,action,title,now());
  }
  function security(user,action,target=""){
    db.prepare("INSERT INTO tv_security(actor,action,target,created) VALUES(?,?,?,?)").run(user?.id||"",action,String(target).slice(0,100),now());
  }
  function cardIndex(board){
    return new Map((board?.columns||[]).flatMap(col=>col.cards.map(card=>[card.id,{column:col,card}])));
  }
  function audit(user,scope,before,after){
    const board=after||before;
    if(!before||!after||before.title!==after.title||before.archived!==after.archived||before.department!==after.department||
      !eq(before.columns.map(({id,title,done})=>({id,title,done})),after.columns.map(({id,title,done})=>({id,title,done}))))event(user,scope,board.id,"",!before?"Доска создана":!after?"Доска удалена":after.archived&&!before.archived?"Доска архивирована":"Доска изменена",board.title);
    const a=cardIndex(before),b=cardIndex(after),people=new Map(directory().map(x=>[x.id,x]));
    for(const id of new Set([...a.keys(),...b.keys()])){
      const old=a.get(id),cur=b.get(id);
      if(eq(old&&{column:old.column.id,card:old.card},cur&&{column:cur.column.id,card:cur.card}))continue;
      const t=cur?.card||old.card,p=old?.card;
      const action=!old?"Задача создана":!cur?"Задача удалена":t.archived&&!p.archived?"Задача архивирована":!t.archived&&p.archived?"Задача восстановлена":t.done&&!p.done?"Задача завершена":old.column.id!==cur.column.id?"Задача перемещена":t.assigneeId!==p.assigneeId?"Изменён ответственный":"Задача изменена";
      event(user,scope,board.id,id,action,t.title);
      if(!cur)continue;
      if(!old)authorSQL.run(scope,board.id,id,"",user.id,user.name,now());
      const previous=new Set((p?.comments||[]).map(x=>x.id));
      for(const comment of t.comments)if(!previous.has(comment.id)){
        authorSQL.run(scope,board.id,id,comment.id,user.id,user.name,now());
        event(user,scope,board.id,id,"Добавлен комментарий",t.title);
      }
      if(scope==="shared"){
        const recipients=new Set([t.assigneeId,...t.collaborators,...t.watchers].filter(Boolean));
        for(const recipient of recipients){
          const person=people.get(recipient);
          if(person?.enabled&&recipient!==user.id)noticeSQL.run(recipient,scope,board.id,id,action+": "+t.title,now());
        }
      }
    }
  }
  function write(user,requested,revision,state,base){
    if(!mayWrite(user,requested))failure("Только просмотр общих досок",403);
    if(!Number.isSafeInteger(revision)||revision<0)failure("Некорректная версия");
    const incoming=clean(state),baseline=base===undefined?null:clean(base),scope=scopeName(user,requested);
    db.exec("BEGIN IMMEDIATE");
    try{
      const current=store.read(scope),full=clean(current.state),view=clean(visible(user,requested,full));
      if(!baseline&&revision!==current.revision&&!eq(incoming,view))failure("Рабочее пространство изменилось",409);
      const old=baseline||view,a=byId(old.boards),b=byId(incoming.boards),all=byId(full.boards),out=new Map(all);
      const changed=[];
      for(const id of new Set([...a.keys(),...b.keys()])){
        const before=a.get(id),next=b.get(id),actual=all.get(id);
        if(eq(before,next))continue;
        if(actual&&permission(user,requested,id)!=="editor")failure("Нет прав на изменение доски",403);
        if(!actual&&before&&next)failure("Доска удалена другим пользователем",409);
        if(!before&&actual&&!eq(actual,next))failure("Идентификатор доски занят",409);
        // Never allow a stale, hidden board to be recreated or modified.
        if(before&&requested==="shared"&&permission(user,requested,id)!=="editor")failure("Нет прав на изменение доски",403);
        const merged=mergeBoard(before,actual,next);
        if(eq(actual,merged))continue;
        if(merged)out.set(id,merged);else out.delete(id);
        changed.push([actual,merged]);
      }
      if(changed.length){
        const result=clean({version:1,boards:[...out.values()]});
        const text=JSON.stringify(result);
        if(Buffer.byteLength(text)>MAX_STATE_BYTES)failure("Рабочее пространство превышает 5 МБ");
        // Validate account references on new assignments. Existing disabled
        // accounts and legacy text assignments remain readable.
        const people=new Set(directory().map(x=>x.id));
        for(const [oldBoard,newBoard] of changed){
          const oldCards=cardIndex(oldBoard),newCards=cardIndex(newBoard),visited=new Set(),visiting=new Set();
          function visit(id){
            if(visited.has(id)||!newCards.has(id))return;
            if(visiting.has(id))failure("Циклическая зависимость задач");
            visiting.add(id);
            const card=newCards.get(id).card;
            for(const ref of [...card.dependsOn,card.parentId].filter(Boolean)){
              if(!newCards.has(ref))failure("Связанная задача не найдена на доске");
              visit(ref);
            }
            visiting.delete(id);visited.add(id);
          }
          for(const id of newCards.keys())visit(id);
          for(const {card,column} of newCards.values()){
            const previousEntry=oldCards.get(card.id),previous=previousEntry?.card;
            if(card.start&&card.due&&card.start>card.due)failure("Дата начала позже срока");
            if((card.done||column.done)&&!(previousEntry&&(previous.done||previousEntry.column.done))){
              for(const ref of card.dependsOn){const dep=newCards.get(ref);if(dep&&!dep.card.done&&!dep.column.done)failure("Сначала выполните зависимость: "+dep.card.title);}
            }
            for(const ref of [card.assigneeId,...card.collaborators,...card.watchers])if(ref&&!people.has(ref)&&![previous?.assigneeId,...(previous?.collaborators||[]),...(previous?.watchers||[])].includes(ref))failure("Неизвестный сотрудник");
            // Comments are immutable once saved, except for removal with the card.
            const oldComments=byId(previous?.comments||[]);
            for(const x of card.comments)if(oldComments.has(x.id)&&!eq(oldComments.get(x.id),x))failure("Сохранённые комментарии нельзя изменять");
            for(const id of oldComments.keys())if(!card.comments.some(x=>x.id===id))failure("Сохранённые комментарии нельзя удалять отдельно от задачи");
          }
        }
        db.prepare("INSERT INTO workspaces(scope,revision,state,updated_at) VALUES(?,?,?,?) ON CONFLICT(scope) DO UPDATE SET revision=excluded.revision,state=excluded.state,updated_at=excluded.updated_at").run(scope,current.revision+1,text,now());
        for(const [oldBoard,newBoard] of changed){
          audit(user,scope,oldBoard,newBoard);
          // Purges remove attachments. Archived cards remain in the board.
          const prev=cardIndex(oldBoard),next=cardIndex(newBoard);
          for(const id of prev.keys())if(!next.has(id)){
            db.prepare("DELETE FROM tv_files WHERE scope=? AND board=? AND card=?").run(scope,oldBoard.id,id);
            db.prepare("DELETE FROM tv_authors WHERE scope=? AND board=? AND card=?").run(scope,oldBoard.id,id);
          }
          if(!newBoard&&requested==="shared")db.prepare("DELETE FROM tv_access WHERE board=?").run(oldBoard.id);
        }
      }
      db.exec("COMMIT");
    }catch(e){db.exec("ROLLBACK");throw e;}
    return read(user,requested);
  }
  function locate(user,requested,boardId,cardId,edit=false){
    const scope=scopeName(user,requested),board=clean(store.read(scope).state).boards.find(b=>b.id===boardId),perm=permission(user,requested,boardId);
    if(!board||!perm)failure("Доска не найдена",404);
    if(edit&&perm!=="editor")failure("Нет прав на изменение доски",403);
    const task=cardId?cardIndex(board).get(cardId):null;
    if(cardId&&!task)failure("Карточка не найдена",404);
    return {scope,board,task};
  }
  function getAccess(user,id){
    if(user.role!=="admin")failure("Требуются права администратора",403);
    locate(user,"shared",id);
    return {...acl(id),revision:store.read("shared").revision};
  }
  function setAccess(user,id,body){
    if(user.role!=="admin")failure("Требуются права администратора",403);
    const {board}=locate(user,"shared",id);
    if(typeof body.restricted!=="boolean"||!Array.isArray(body.rules)||body.rules.length>100)failure("Некорректные права");
    const people=new Set(store.listMembers().map(x=>x.id)),ids=new Set();
    const rules=body.rules.map(x=>{
      if(!x||!people.has(x.id)||ids.has(x.id)||!["editor","viewer"].includes(x.role))failure("Некорректные права");
      ids.add(x.id);return {id:x.id,role:x.role};
    });
    db.exec("BEGIN IMMEDIATE");
    try{
      const current=store.read("shared");
      if(body.revision!==current.revision)failure("Доска изменилась, откройте настройки заново",409);
      db.prepare("INSERT INTO tv_access(board,restricted,rules) VALUES(?,?,?) ON CONFLICT(board) DO UPDATE SET restricted=excluded.restricted,rules=excluded.rules").run(id,body.restricted?1:0,JSON.stringify(rules));
      db.prepare("UPDATE workspaces SET revision=revision+1,updated_at=? WHERE scope='shared'").run(now());
      event(user,"shared",id,"","Изменены права доступа",board.title);
      security(user,"board_access",id);db.exec("COMMIT");
    }catch(e){db.exec("ROLLBACK");throw e;}
    return getAccess(user,id);
  }
  function overview(user){
    const tasks=[],boards=[];
    for(const requested of ["shared","personal"]){
      const r=read(user,requested);
      for(const b of r.state.boards){
        boards.push({id:b.id,title:b.title,department:b.department,archived:b.archived,scope:requested});
        for(const col of b.columns)for(const t of col.cards)tasks.push({id:t.id,boardId:b.id,board:b.title,department:b.department,scope:requested,column:col.title,columnId:col.id,title:t.title,assignee:t.assignee,assigneeId:t.assigneeId,collaborators:t.collaborators,watchers:t.watchers,start:t.start,due:t.due,priority:t.priority,done:t.done||col.done,archived:t.archived||b.archived,estimate:t.estimate,spent:t.spent});
      }
    }
    return {tasks,boards,directory:directory()};
  }
  function canSee(user,scope,board){
    const requested=scope==="shared"?"shared":scope==="personal:"+user.id?"personal":null;
    return !!requested&&!!permission(user,requested,board)&&store.read(scope).state.boards.some(b=>b.id===board);
  }
  function history(user,requested,board,card){
    if(board)locate(user,requested,board,card);
    const scope=scopeName(user,requested),allowed=new Set(read(user,requested).state.boards.map(b=>b.id));
    let rows;
    if(board&&card)rows=db.prepare("SELECT * FROM tv_events WHERE scope=? AND board=? AND card=? ORDER BY id DESC LIMIT 300").all(scope,board,card);
    else if(board)rows=db.prepare("SELECT * FROM tv_events WHERE scope=? AND board=? ORDER BY id DESC LIMIT 300").all(scope,board);
    else rows=db.prepare("SELECT * FROM tv_events WHERE scope=? ORDER BY id DESC LIMIT 1000").all(scope).filter(x=>allowed.has(x.board)).slice(0,300);
    return rows;
  }
  function inbox(user){
    const allowed=new Set(read(user,"shared").state.boards.map(b=>b.id));
    return db.prepare("SELECT id,scope,board,card,message,created,seen FROM tv_notices WHERE recipient=? ORDER BY id DESC LIMIT 300").all(user.id).filter(n=>n.scope==="shared"&&allowed.has(n.board));
  }
  function markSeen(user,id){
    if(id===null)db.prepare("UPDATE tv_notices SET seen=1 WHERE recipient=?").run(user.id);
    else {if(!Number.isSafeInteger(id))failure("Некорректное уведомление");db.prepare("UPDATE tv_notices SET seen=1 WHERE recipient=? AND id=?").run(user.id,id);}
  }
  function cardInfo(user,requested,board,card){
    const {scope}=locate(user,requested,board,card);
    return {authors:db.prepare("SELECT comment,actor,actor_name,created FROM tv_authors WHERE scope=? AND board=? AND card=?").all(scope,board,card),files:db.prepare("SELECT id,name,size,actor_name,created FROM tv_files WHERE scope=? AND board=? AND card=? ORDER BY created").all(scope,board,card),history:history(user,requested,board,card)};
  }
  function upload(user,requested,board,card,name,bytes){
    const {scope}=locate(user,requested,board,card,true);
    if(typeof name!=="string"||!name.trim()||name.length>200||/[\x00-\x1f\x7f/\\]/.test(name))failure("Некорректное имя файла");
    if(!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>MAX_FILE)failure("Файл должен быть от 1 байта до 5 МБ");
    const count=db.prepare("SELECT count(*) n FROM tv_files WHERE scope=? AND board=? AND card=?").get(scope,board,card).n;
    const total=db.prepare("SELECT coalesce(sum(size),0) n FROM tv_files").get().n;
    if(count>=10||total+bytes.length>MAX_FILES_TOTAL)failure("Лимит вложений: 10 на карточку, 100 МБ на сервер");
    const id=crypto.randomUUID();
    db.exec("BEGIN IMMEDIATE");
    try{db.prepare("INSERT INTO tv_files VALUES(?,?,?,?,?,?,?,?,?,?)").run(id,scope,board,card,name,bytes.length,bytes,user.id,user.name,now());event(user,scope,board,card,"Прикреплён файл",name);db.exec("COMMIT");}
    catch(e){db.exec("ROLLBACK");throw e;}
    return {id,name,size:bytes.length};
  }
  function file(user,id,edit=false){
    const row=db.prepare("SELECT * FROM tv_files WHERE id=?").get(id);
    if(!row||!canSee(user,row.scope,row.board))failure("Файл не найден",404);
    const requested=row.scope==="shared"?"shared":"personal";
    locate(user,requested,row.board,row.card,edit);return row;
  }
  function removeFile(user,id){
    const row=file(user,id,true);
    db.exec("BEGIN IMMEDIATE");
    try{db.prepare("DELETE FROM tv_files WHERE id=?").run(id);event(user,row.scope,row.board,row.card,"Удалён файл",row.name);db.exec("COMMIT");}
    catch(e){db.exec("ROLLBACK");throw e;}
  }
  function securityLog(user){
    if(user.role!=="admin")failure("Требуются права администратора",403);
    return db.prepare("SELECT * FROM tv_security ORDER BY id DESC LIMIT 500").all();
  }
  return {read,write,directory,getAccess,setAccess,overview,history,inbox,markSeen,cardInfo,upload,file,removeFile,security,securityLog};
}
// The browser uses exactly the same pure validation and merge functions as
// the server. No independent copy to maintain and no additional runtime asset.
function renderModel(html){
  const marker="/* TASKSVIEWER_MODEL */";
  if(html.split(marker).length!==2)throw Error("Board model marker not found or duplicated");
  const source=[
    validateState.toString(),
    "const eq="+eq.toString()+";",
    "const byId="+byId.toString()+";",
    failure.toString(),mergeValue.toString(),mergeBoard.toString(),mergeVisible.toString()
  ].join("\n");
  if(/<\/script/i.test(source))throw Error("Invalid browser model");
  return html.replace(marker,()=>source);
}
module.exports={teamStore,renderModel,MAX_FILE,failure};
