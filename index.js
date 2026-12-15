// PyMonitor Node.js 版（index.js 单文件入口）
// 环境变量: ADMIN_PASSWORD（必填）, PORT（默认3000）
// MySQL 备份: MYSQL_URL 或 MYSQL_HOST/MYSQL_PORT/MYSQL_USER/MYSQL_PASSWORD/MYSQL_DATABASE
// 电报推送: TG_TOKEN/TG_CHAT（也可在设置里填）
const http=require('http'),fs=require('fs'),path=require('path'),net=require('net');
const PORT=process.env.PORT||3000;
const ADMIN_PASSWORD=process.env.ADMIN_PASSWORD||'admin';
const DATA_DIR=process.env.DATA_DIR||(fs.existsSync('/data')?'/data':__dirname);
try{fs.mkdirSync(DATA_DIR,{recursive:true});}catch(e){}
const DATA_FILE=process.env.DATA_FILE||path.join(DATA_DIR,'data.json');
const BACKUP_FILE=path.join(DATA_DIR,'backup.json');
console.log('DATA_DIR',DATA_DIR,'exists',fs.existsSync(DATA_DIR));
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let store={monitors:[],groups:[],tg:{},events:[],adminPassword:'',mysqlUrl:''};
function adminPassword(){return store.adminPassword||ADMIN_PASSWORD;}
function sanitize(a){return Array.isArray(a)?a.filter(m=>m&&typeof m==='object'&&m.url).map(m=>({name:String(m.name||'监控'),url:String(m.url),type:m.type||'https',group:m.group||'默认分组',codes:m.codes||'200-399',up:!!m.up,code:m.code||0,msg:m.msg||'',latency:m.latency||0,checked:m.checked||0,history:Array.isArray(m.history)?m.history:[],alerted:!!m.alerted,enabled:m.enabled===undefined?true:!!m.enabled})):[]}
function load(){try{const d=JSON.parse(fs.readFileSync(DATA_FILE,'utf8'));store={monitors:sanitize(d.monitors||d),groups:Array.isArray(d.groups)?d.groups:[],tg:d.tg||{},events:Array.isArray(d.events)?d.events:[],adminPassword:typeof d.adminPassword==='string'?d.adminPassword:'',mysqlUrl:typeof d.mysqlUrl==='string'?d.mysqlUrl:''};}catch(e){}return store;}
function save(){try{fs.writeFileSync(DATA_FILE,JSON.stringify(store,null,2));}catch(e){console.error('save',e.message)}}
load();
function codeExpected(code,rule){for(const part of String(rule).split(/[,，;；\s]+/).filter(Boolean)){const p=part.toLowerCase();if(/^\dxx$/.test(p)&&Math.floor(code/100)===+p[0])return true;const m=p.match(/^(\d+)-(\d+)$/);if(m&&code>=+m[1]&&code<=+m[2])return true;if(/^\d+$/.test(p)&&code===+p)return true;}return false;}
function cleanHostPort(raw){let s=String(raw||'').trim();s=s.replace(/^[a-z][a-z0-9+.-]*:\/\//i,'');if(s.includes('@'))s=s.slice(s.lastIndexOf('@')+1);return s.split(/[/?#]/)[0];}
// ---- MySQL 备份/恢复（mysql2，未配置时本地 backup.json 兜底）----
function mysqlConfig(){
  if(store.mysqlUrl)return store.mysqlUrl;
  if(process.env.MYSQL_URL)return process.env.MYSQL_URL;
  if(process.env.MYSQL_HOST)return{host:process.env.MYSQL_HOST,port:+(process.env.MYSQL_PORT||3306),user:process.env.MYSQL_USER,password:process.env.MYSQL_PASSWORD,database:process.env.MYSQL_DATABASE};
  return null;
}
function mysqlErr(e){
  const code=e&&e.code||'';let m=String(e&&e.message||e);
  m=m.replace(/mysql:\/\/[^\s'"]+/gi,'mysql://***').replace(/(password|pwd)=[^&\s]+/gi,'$1=***');
  const hint={'ER_ACCESS_DENIED_ERROR':'账号或密码不对','ER_BAD_DB_ERROR':'数据库不存在，请先建库或改地址里的库名','ENOTFOUND':'主机名解析不了，检查主机地址','ECONNREFUSED':'连不上端口，检查主机/端口和远程访问是否开启','ETIMEDOUT':'连接超时，检查防火墙/远程访问','ECONNRESET':'连接被断开，可能需要 SSL','ER_SECURE_TRANSPORT_REQUIRED':'服务器要求 TLS 加密连接','ER_NOT_SUPPORTED_AUTH_MODE':'认证方式不支持','HANDSHAKE_NO_SSL_SUPPORT':'服务器不支持 SSL'}[code];
  return (hint?hint+'；':'')+(code?code+' ':'')+m.slice(0,200);
}
function sslModeOf(v){
  const x=String(v??'').trim().toLowerCase();
  if(['false','0','disabled','disable','off','none','no'].includes(x))return 'disabled';
  if(['true','1','required','require','verify-ca','verify_ca','verify_identity','verify-identity','yes'].includes(x))return 'required';
  return 'auto'; // preferred/未写：先 TLS，失败自动非 TLS
}
function parseMysqlUrl(rawIn){
  let raw=String(rawIn||'').trim().replace(/^["']|["';]$/g,'');
  try{
    // key=value 格式：Server=h;Port=3306;Database=db;Uid=u;Pwd=p;SslMode=Required
    if(!raw.includes('://')&&/;/.test(raw)&&/=/.test(raw)){
      const kv={};for(const part of raw.split(';')){const i=part.indexOf('=');if(i>0)kv[part.slice(0,i).trim().toLowerCase()]=part.slice(i+1).trim();}
      const cfg={host:kv.server||kv.host||kv.hostname,port:+(kv.port||3306),user:kv.uid||kv.user||kv.username||kv['user id'],password:kv.pwd||kv.password||'',database:kv.database||kv.db||kv['initial catalog'],connectTimeout:10000,_sslMode:sslModeOf(kv.sslmode||kv.ssl||kv['ssl mode'])};
      if(!cfg.host||!cfg.database)throw new Error('地址里没写主机或数据库名');
      return cfg;
    }
    raw=raw.replace(/^jdbc:/i,'').replace(/^(mysql2|mariadb|mysql\+[a-z]+):\/\//i,'mysql://');
    if(!raw.includes('://'))raw='mysql://'+raw;
    const u=new URL(raw),q=u.searchParams;
    const cfg={host:u.hostname,port:+(u.port||q.get('port')||3306),
      user:decodeURIComponent(u.username||q.get('user')||q.get('username')||''),
      password:decodeURIComponent(u.password||q.get('password')||q.get('pwd')||''),
      database:decodeURIComponent(u.pathname.replace(/^\//,'')||q.get('database')||q.get('db')||''),
      connectTimeout:10000,
      _sslMode:sslModeOf(q.get('ssl')||q.get('ssl-mode')||q.get('sslmode')||q.get('sslMode')||process.env.MYSQL_SSL||'')};
    if(!cfg.host)throw new Error('地址里没写主机');
    if(!cfg.database)throw new Error('地址里没写数据库名，格式 mysql://账号:密码@主机:3306/数据库名');
    return cfg;
  }catch(e){if(/数据库名|主机/.test(e.message))throw e;throw new Error('MySQL 地址格式不对，要 mysql://账号:密码@主机:3306/数据库名');}
}
async function mysqlConn(createBackupTable=true){
  let cfg=mysqlConfig(); if(!cfg)return null;
  if(typeof cfg==='string')cfg=parseMysqlUrl(cfg);
  else cfg={...cfg,connectTimeout:10000,_sslMode:cfg.ssl===false?'disabled':sslModeOf(process.env.MYSQL_SSL||'')};
  let mysql; try{mysql=require('mysql2/promise');}catch(e){throw new Error('未安装 mysql2，请先 npm install');}
  const mode=cfg._sslMode||'auto';const base={...cfg};delete base._sslMode;delete base.ssl;
  const tls={...base,ssl:{rejectUnauthorized:false}},plain={...base};
  const attempts=mode==='required'?[tls]:mode==='disabled'?[plain]:[tls,plain];
  let conn,lastErr;
  for(let i=0;i<attempts.length;i++){
    try{conn=await mysql.createConnection(attempts[i]);break;}
    catch(e){
      lastErr=e;const code=e&&e.code||'',msg=String(e&&e.message||e);
      // 账号/库名/主机错误重试另一种加密方式也没用，直接报
      if(['ER_ACCESS_DENIED_ERROR','ER_BAD_DB_ERROR','ENOTFOUND','ER_NOT_SUPPORTED_AUTH_MODE'].includes(code))break;
      // 只有传输/握手类错误才换 TLS/非 TLS 重试
      if(i+1<attempts.length&&!/ssl|tls|secure transport|handshake|ECONNRESET|PROTOCOL|packet|certificate/i.test(code+' '+msg))break;
    }
  }
  if(!conn)throw new Error(mysqlErr(lastErr));
  if(createBackupTable){
    try{await conn.execute('CREATE TABLE IF NOT EXISTS pymonitor_backup(id BIGINT AUTO_INCREMENT PRIMARY KEY,data LONGTEXT NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)');}
    catch(e){await conn.end().catch(()=>{});throw new Error('建表失败（账号可能没建表权限）：'+mysqlErr(e));}
  }
  return conn;
}
async function backupToMysql(){
  const data=JSON.stringify({...store,adminPassword:undefined,mysqlUrl:undefined});
  const conn=await mysqlConn();
  if(!conn){fs.writeFileSync(BACKUP_FILE,data);return'未配置 MySQL，已备份到本地 backup.json';}
  try{await conn.execute('INSERT INTO pymonitor_backup(data) VALUES(?)',[data]);return'✅ 已备份到 MySQL';}
  finally{await conn.end().catch(()=>{});}
}
function parseJsonValue(v){
  if(Buffer.isBuffer(v))v=v.toString('utf8');
  return typeof v==='string'?JSON.parse(v):v;
}
function normalizeGroups(groups){
  if(!Array.isArray(groups))return[];
  const rows=groups.map(g=>typeof g==='string'?{name:g}:g).filter(g=>g&&g.name);
  rows.sort((a,b)=>(a.sort_order||0)-(b.sort_order||0)||(a.id||0)-(b.id||0));
  return[...new Set(rows.map(g=>String(g.name)))];
}
// 原版 Flask 备份：pymonitor_backup_sets 元数据 + pymonitor_backup_rows 分表 JSON 行
// （users/groups/monitors/incidents/app_settings/region_agents），转成 Node 版 store。
function legacyTablesToStore(tables){
  const groups=Array.isArray(tables.groups)?tables.groups:[];
  const groupName=new Map(groups.map(g=>[String(g.id),String(g.name||'默认分组')]));
  const incidents=Array.isArray(tables.incidents)?tables.incidents:[];
  const openByMonitor=new Map();
  for(const i of incidents)if(String(i.status||'').toLowerCase()==='open')openByMonitor.set(String(i.monitor_id),i);
  const monitors=(Array.isArray(tables.monitors)?tables.monitors:[]).map(m=>{
    const open=openByMonitor.get(String(m.id));
    return{name:m.name||'监控',url:m.url||'',type:m.monitor_type||m.type||'https',
      group:m.group||groupName.get(String(m.group_id))||'默认分组',
      codes:m.expected_status_codes||m.codes||'200-399',
      up:!open,code:0,msg:open?(open.reason||'故障'):'未检测',latency:0,checked:0,history:[],alerted:!!open,
      enabled:m.enabled===undefined?true:!!m.enabled};
  });
  const byId=new Map((Array.isArray(tables.monitors)?tables.monitors:[]).map(m=>[String(m.id),m]));
  const ts=v=>{const n=Number(v||0);return n>1e12?n:n*1000;};
  const events=[];
  for(const i of incidents){
    const m=byId.get(String(i.monitor_id))||{};
    if(i.started_at)events.push({name:m.name||'监控',url:m.url||'',kind:'故障',ts:ts(i.started_at),code:0});
    if(i.ended_at)events.push({name:m.name||'监控',url:m.url||'',kind:'恢复',ts:ts(i.ended_at),code:0});
  }
  events.sort((a,b)=>b.ts-a.ts);
  const settings={};
  for(const r of(Array.isArray(tables.app_settings)?tables.app_settings:[]))if(r&&r.key)settings[r.key]=r.value;
  // 原版电报 token 是用原版 SECRET_KEY 加密的，Node 版解不开，只带 Chat ID，保留当前 token。
  const tg={...(store.tg||{})};
  if(settings.telegram_chat_id)tg.chat=String(settings.telegram_chat_id);
  return{monitors,groups:normalizeGroups(groups),tg,events:events.slice(0,200)};
}
function normalizeRestored(d){
  if(Array.isArray(d))return{monitors:sanitize(d),groups:[],tg:store.tg||{},events:[]};
  if(!d||typeof d!=='object')throw new Error('备份内容不是有效数据');
  const tables=d.tables&&typeof d.tables==='object'?d.tables:d;
  const looksLegacy=['users','incidents','app_settings','region_agents'].some(k=>Array.isArray(tables[k]))||
    (Array.isArray(tables.monitors)&&tables.monitors.some(m=>m&&('monitor_type'in m||'group_id'in m||'expected_status_codes'in m)));
  if(looksLegacy)return legacyTablesToStore(tables);
  return{monitors:sanitize(d.monitors||[]),groups:normalizeGroups(d.groups),
    tg:d.tg&&typeof d.tg==='object'?d.tg:(store.tg||{}),
    events:Array.isArray(d.events)?d.events:[]};
}
async function mysqlTableExists(conn,name){
  const[rows]=await conn.query('SHOW TABLES LIKE ?',[name]);
  return rows.length>0;
}
async function collectMysqlBackups(conn){
  const candidates=[];
  if(await mysqlTableExists(conn,'pymonitor_backup')){
    const[rows]=await conn.execute('SELECT id,data,created_at FROM pymonitor_backup ORDER BY id DESC LIMIT 100');
    for(const r of rows){
      let count=0;try{count=normalizeRestored(parseJsonValue(r.data)).monitors.length;}catch(e){}
      candidates.push({kind:'new',key:'new:'+r.id,id:r.id,at:new Date(r.created_at).getTime()||0,count,data:r.data});
    }
  }
  if(await mysqlTableExists(conn,'pymonitor_backup_sets')&&await mysqlTableExists(conn,'pymonitor_backup_rows')){
    const[cols]=await conn.query('SHOW COLUMNS FROM pymonitor_backup_sets');
    const hasStatus=cols.some(c=>(c.Field||c.field)==='status');
    const hasCounts=cols.some(c=>(c.Field||c.field)==='row_counts');
    const[sets]=await conn.execute(`SELECT backup_id,created_at${hasCounts?',row_counts':''} FROM pymonitor_backup_sets${hasStatus?" WHERE status='completed'":''} ORDER BY created_at DESC LIMIT 100`);
    let countMap={};
    try{const[cs]=await conn.execute("SELECT backup_id,COUNT(*) AS c FROM pymonitor_backup_rows WHERE table_name='monitors' GROUP BY backup_id");
      for(const r of cs)countMap[String(r.backup_id)]=Number(r.c)||0;}catch(e){}
    for(const r of sets){
      let count=countMap[String(r.backup_id)];
      if(count===undefined&&hasCounts){try{count=Number((parseJsonValue(r.row_counts)||{}).monitors)||0;}catch(e){count=0;}}
      candidates.push({kind:'legacy',key:'legacy:'+r.backup_id,backupId:r.backup_id,at:(Number(r.created_at)||0)*1000,count:count||0});
    }
  }
  candidates.sort((a,b)=>b.at-a.at);
  return candidates;
}
async function listMysqlBackups(){
  const conn=await mysqlConn(false);
  if(!conn)throw new Error('未配置 MySQL，请先保存远程 MySQL 地址');
  try{
    const list=await collectMysqlBackups(conn);
    return list.slice(0,10).map(c=>{const shortId=String(c.backupId??c.id??'').slice(0,8);
      const timeText=c.at?new Date(c.at).toLocaleString('zh-CN',{hour12:false}):'时间未知';
      return{key:c.key,kind:c.kind,at:c.at,count:c.count,shortId,timeText,
      label:timeText+' · '+c.count+' 条 · '+shortId};});
  }finally{await conn.end().catch(()=>{});}
}
async function restoreFromMysql(selectedKey){
  const conn=await mysqlConn(false);
  let restored=null,source='';
  if(!conn){
    if(selectedKey)throw new Error('未配置 MySQL，请先保存远程 MySQL 地址');
    if(!fs.existsSync(BACKUP_FILE))throw new Error('未配置 MySQL，也没有本地备份。请先点「一键备份」备份一次，或配置 MYSQL_URL 后再恢复。');
    let raw;try{raw=fs.readFileSync(BACKUP_FILE,'utf8');}catch(e){throw new Error('本地备份读取失败，请重新备份一次，或配置 MYSQL_URL 后再恢复。');}
    restored=normalizeRestored(parseJsonValue(raw));source='本地 backup.json';
  }else{
    try{
      // 新版单表 pymonitor_backup 与原版 sets/rows 两套都认；
      // 指定 selectedKey 时只恢复选中的那条；未指定时优先最近一份“有监控数据”的。
      let candidates=await collectMysqlBackups(conn);
      if(selectedKey){
        candidates=candidates.filter(c=>c.key===String(selectedKey));
        if(!candidates.length)throw new Error('选中的备份不存在了，请重新打开备份列表再选');
      }
      if(!candidates.length)throw new Error('MySQL 里还没有备份（新版和原版备份表都没有），请先点「一键备份到 MySQL」备份一次再恢复');
      let fallback=null,lastErr=null;
      for(const c of candidates){
        try{
          let data;
          if(c.kind==='new')data=parseJsonValue(c.data);
          else{
            const[rows]=await conn.execute('SELECT table_name,row_no,payload FROM pymonitor_backup_rows WHERE backup_id=? ORDER BY table_name,row_no',[c.backupId]);
            const tables={};
            for(const r of rows){
              if(['checks','region_checks'].includes(r.table_name))continue;
              (tables[r.table_name]=tables[r.table_name]||[]).push(parseJsonValue(r.payload));
            }
            data=tables;
          }
          const value=normalizeRestored(data);
          const label=(c.kind==='legacy'?'原版 MySQL 备份':'MySQL 备份')+(c.at?'（'+new Date(c.at).toLocaleString('zh-CN')+'，'+value.monitors.length+' 个监控）':'');
          if(selectedKey){restored=value;source=label;break;}
          if(value.monitors.length){restored=value;source=label;break;}
          if(!fallback)fallback={value,label};
        }catch(e){lastErr=e;if(selectedKey)throw e;}
      }
      if(!restored&&fallback){restored=fallback.value;source=fallback.label;}
      if(!restored)throw new Error('MySQL 备份读取失败：'+mysqlErr(lastErr||new Error('备份内容为空')));
    }finally{await conn.end().catch(()=>{});}
  }
  store={monitors:sanitize(restored.monitors),groups:restored.groups,tg:restored.tg,events:restored.events,
    adminPassword:store.adminPassword,mysqlUrl:store.mysqlUrl};
  save(); return `✅ 已从${source}恢复 ${store.monitors.length} 个监控、${store.groups.length} 个分组`;
}
// ---- 检测：HTTP/HTTPS/TCP/PING/MySQL/MariaDB（net socket 真连 3306）----
function tcpCheck(host,port,timeout=10000){
  return new Promise((resolve,reject)=>{
    const sock=net.connect({host,port}); let done=false;
    const finish=(fn,v)=>{if(done)return;done=true;try{sock.destroy()}catch(e){}fn(v);};
    sock.setTimeout(timeout,()=>finish(reject,new Error('连接超时')));
    sock.once('connect',()=>{
      // MySQL 服务端会先发握手包，等一小会儿收到数据更真实；收不到也算连通
      let got=false; sock.once('data',()=>{got=true;finish(resolve,'握手正常');});
      setTimeout(()=>finish(resolve,got?'握手正常':'已连通'),800);
    });
    sock.once('error',e=>finish(reject,e));
  });
}
async function checkOne(m){
  const t=Date.now(); let up=false,code=0,msg='';
  try{
    const type=(m.type||'https').toLowerCase();
    if(['tcp','mysql','mariadb','ping'].includes(type)){
      let host=cleanHostPort(m.url); let port=type==='ping'?80:(type==='tcp'?80:3306);
      const hp=host.match(/^(.+):(\d+)$/); if(hp){host=hp[1];port=+hp[2];}
      const r=await tcpCheck(host,port); up=true; code=200; msg=type.toUpperCase()+' '+r;
    }else{
      const r=await fetch(m.url,{redirect:'manual',signal:AbortSignal.timeout(12000),headers:{'User-Agent':'PyMonitor-Node/1.0'}});
      code=r.status; up=codeExpected(code,m.codes||'200-399'); msg=up?'HTTP 200':'HTTP '+code; try{await r.body?.cancel()}catch(e){}
    }
  }catch(e){msg=String(e.message||e).slice(0,120);if(/ECONNREFUSED/.test(msg))msg='连接被拒绝（端口未开放或主机不可达）';}
  const history=[...(m.history||[]),up?'up':'down'].slice(-36);
  return {...m,up,code,msg,latency:Date.now()-t,checked:Date.now(),history};
}
let checking=false;
async function runChecks(){
  if(checking||!store.monitors.length)return; checking=true;
  try{
    const list=store.monitors.filter(m=>m.enabled!==false);
    const out=await Promise.all(list.map(checkOne));
    for(let i=0;i<out.length;i++){
      if(list[i]&&list[i].up!==out[i].up)
        store.events.unshift({name:out[i].name,url:out[i].url,kind:out[i].up?'恢复':'故障',ts:Date.now(),code:out[i].code||0});
    }
    store.events=store.events.slice(0,200);
    const tgToken=store.tg.token||process.env.TG_TOKEN,tgChat=store.tg.chat||process.env.TG_CHAT;
    if(tgToken&&tgChat){
      for(let i=0;i<out.length;i++){
        const needFault=!out[i].up&&!list[i].alerted, needRecover=out[i].up&&list[i].alerted;
        if(needFault||needRecover){
          const text=`${out[i].up?'✅ 恢复':'🔴 故障'} ${out[i].name}\n${out[i].url}\n${out[i].msg}`;
          const r=await fetch(`https://api.telegram.org/bot${tgToken}/sendMessage`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({chat_id:tgChat,text})}).catch(()=>null);
          if(r&&r.ok)out[i].alerted=needFault;
        }
      }
    }
    // 合并最新列表，避免检测期间新增的监控被覆盖删除
    const byUrl=new Map(out.map(m=>[m.url,m]));
    store.monitors=store.monitors.map(m=>byUrl.get(m.url)||m);
    save();
  }catch(e){console.error('runChecks',e.message);} finally{checking=false;}
}
function authed(req){return (req.headers.cookie||'').includes('pm_auth='+encodeURIComponent(adminPassword()));}
// 服务器真实位置/天气（ip-api 定位本机出口 IP，缓存1小时）
let srvInfo={country:'',countryName:'',region:'',city:'',colo:'',latitude:0,longitude:0,ip:'',isp:''},srvAt=0;
// countryCode（如 US/CN）→ 国旗图片（flagcdn，手机也能显示），非法代码返回 🌐
function flagImg(code){const c=String(code||'').trim().toLowerCase();if(!/^[a-z]{2}$/.test(c))return '🌐';return `<img src="https://flagcdn.com/w40/${c}.png" alt="${c.toUpperCase()}" style="width:20px;height:auto;border-radius:3px;vertical-align:-3px;box-shadow:0 1px 4px rgba(0,0,0,.4)">`;}
async function serverInfo(){
  if(Date.now()-srvAt<3600e3)return srvInfo; srvAt=Date.now();
  try{const r=await fetch('http://ip-api.com/json/',{signal:AbortSignal.timeout(5000)});const d=await r.json();
    if(d&&d.status==='success')srvInfo={country:d.countryCode||'',countryName:d.country||'',region:d.regionName||'',city:d.city||'',colo:'',latitude:d.lat,longitude:d.lon,ip:d.query||'',isp:d.isp||d.org||''};}catch(e){}
  return srvInfo;
}
function publicPage(list){
  const up=list.filter(m=>m.up).length,rate=list.length?Math.round(up*100/list.length):0;
  const mask=n=>String(n||'监控').includes('@')?String(n).split('@')[0]:String(n||'监控');
  const cards=list.map(m=>`<article class="mcard ${m.up?'up':'down'}"><div class="mtop"><div class="sym">${esc(mask(m.name)[0].toUpperCase())}<i></i></div><div class="mtitle"><h3>${esc(mask(m.name))}</h3><span class="pill">${m.up?'● 在线':'● 离线'}</span></div><div class="lat">${m.latency??'-'} ms</div></div><div class="hist">${(m.history||[]).map(h=>`<i class="${h}"></i>`).join('')}${'<i class="empty"></i>'.repeat(Math.max(0,36-(m.history||[]).length))}</div></article>`).join('');
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>公开状态页 · PyMonitor</title><style>*{box-sizing:border-box}body{margin:0;font-family:system-ui;background:radial-gradient(900px 500px at 80% -10%,#1d4ed866,transparent),linear-gradient(160deg,#0a1f3d,#061226);color:#eaf6ff;min-height:100vh;padding:22px}.wrap{max-width:900px;margin:0 auto}h1{margin:0;font-size:30px}.sub{color:#9fc7e8;margin:6px 0 16px}.stats{display:grid;grid-template-columns:1fr 1fr;gap:14px}.stat{border-radius:18px;padding:18px;background:rgba(14,42,80,.85);border:1px solid rgba(56,189,248,.4)}.stat b{font-size:32px;display:block}.grid{display:grid;gap:14px;margin-top:16px}.mcard{background:rgba(10,28,56,.9);border:1px solid rgba(52,211,153,.45);border-radius:18px;padding:16px}.mcard.down{border-color:rgba(251,113,133,.55)}.mtop{display:flex;gap:12px;align-items:center}.sym{position:relative;width:52px;height:52px;flex:none;border-radius:50%;display:grid;place-items:center;font-size:22px;font-weight:800;background:radial-gradient(circle at 35% 30%,#2dd4bf,#0f766e)}.sym i{position:absolute;right:1px;bottom:3px;width:11px;height:11px;border-radius:50%;background:#22e584;border:2px solid #081a36}.down .sym i{background:#ff4d6d}.mtitle{flex:1}.mtitle h3{margin:0}.pill{display:inline-block;margin-top:5px;padding:3px 9px;border-radius:999px;background:rgba(34,229,132,.15);color:#34d399;font-size:12px}.down .pill{background:rgba(255,77,109,.15);color:#fb7185}.lat{font-size:20px;font-weight:800;color:#7dd3fc}.hist{display:flex;gap:2px;margin-top:12px}.hist i{flex:1;height:18px;border-radius:3px;background:#22e584}.hist i.down{background:#ff4d6d}.hist i.empty{background:rgba(255,255,255,.12)}</style></head><body><div class="wrap"><h1>公开状态页<span style="color:#38bdf8">.</span></h1><div class="sub">服务运行状态 · 每分钟自动检测</div><div class="stats"><div class="stat"><small>在线率</small><b>${rate}%</b><small>${up} / ${list.length} 个服务在线</small></div><div class="stat"><small>监控项目</small><b>${list.length}</b><small>已配置项目</small></div></div><div class="grid">${cards||'<p style="color:#9fc7e8">暂无监控</p>'}</div></div></body></html>`;
}
function loginPage(msg=''){
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>登录 · PyMonitor</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:18px;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;color:#eaf6ff;overflow:hidden;background:#030b1d}
.bg{position:fixed;inset:-4%;z-index:-3;background:linear-gradient(rgba(3,11,29,.28),rgba(3,11,29,.45)),url('https://wallpaperbat.com/img/389651-space-universe-blue-nebula-outer-space-darkness-stars-glow.jpg') center/cover no-repeat #030b1d;animation:aurora 26s ease-in-out infinite alternate}
@keyframes aurora{0%{transform:scale(1) translate(0,0)}100%{transform:scale(1.09) translate(-1.2%,1.2%)}}
.gridbg{position:fixed;inset:0;z-index:-2;background-image:linear-gradient(rgba(125,211,252,.07) 1px,transparent 1px),linear-gradient(90deg,rgba(125,211,252,.07) 1px,transparent 1px);background-size:44px 44px;mask-image:radial-gradient(70% 60% at 50% 45%,#000,transparent)}
.stars{position:fixed;inset:0;z-index:-1;background-image:radial-gradient(2px 2px at 12% 22%,#fff,transparent),radial-gradient(1.5px 1.5px at 78% 14%,#bae6fd,transparent),radial-gradient(2px 2px at 88% 68%,#fff,transparent),radial-gradient(1.5px 1.5px at 22% 82%,#a5f3fc,transparent),radial-gradient(1.5px 1.5px at 55% 8%,#fff,transparent),radial-gradient(2px 2px at 40% 92%,#c4b5fd,transparent);animation:twinkle 3.2s ease-in-out infinite alternate}
@keyframes twinkle{from{opacity:.45}to{opacity:1}}
.card{position:relative;width:min(380px,calc(100vw - 32px));padding:36px 30px 28px;border-radius:26px;text-align:center;background:linear-gradient(160deg,rgba(21,58,110,.55),rgba(6,20,44,.72));backdrop-filter:blur(18px) saturate(150%);-webkit-backdrop-filter:blur(18px) saturate(150%);border:1px solid rgba(125,211,252,.45);box-shadow:0 24px 60px rgba(0,0,0,.55),0 0 45px rgba(56,189,248,.35),inset 0 1px 0 rgba(255,255,255,.25);animation:rise .7s cubic-bezier(.2,.9,.3,1.2) both}
@keyframes rise{from{opacity:0;transform:translateY(26px) scale(.96)}to{opacity:1;transform:none}}
.card:before{content:"";position:absolute;inset:-2px;border-radius:28px;padding:2px;background:conic-gradient(from var(--a,0deg),#22d3ee,#3b82f6,#a855f7,#10b981,#22d3ee);-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;animation:spin 6s linear infinite;pointer-events:none}
@property --a{syntax:"<angle>";initial-value:0deg;inherits:false}
@keyframes spin{to{--a:360deg}}
.logo-wrap{position:relative;width:92px;height:92px;margin:0 auto 14px}
.logo-wrap:before{content:"";position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 0deg,transparent 0 70%,#22d3ee,#a855f7,transparent);animation:halo 3.5s linear infinite;filter:drop-shadow(0 0 12px rgba(56,189,248,.8))}
.logo-wrap:after{content:"";position:absolute;inset:7px;border-radius:50%;border:1px dashed rgba(125,211,252,.55);animation:halo 9s linear infinite reverse}
@keyframes halo{to{transform:rotate(360deg)}}
.logo{position:absolute;inset:13px;border-radius:50%;display:grid;place-items:center;font-size:32px;background:radial-gradient(circle at 32% 28%,#a5f3fc,#38bdf8 38%,#1d4ed8 72%,#172554);box-shadow:0 0 34px rgba(56,189,248,.85),inset 0 -8px 18px rgba(0,0,0,.35),inset 0 6px 12px rgba(255,255,255,.45);animation:float 3.6s ease-in-out infinite}
@keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-5px)}}
h1{margin:0;font-size:36px;letter-spacing:.5px;background:linear-gradient(90deg,#e0f2fe,#38bdf8,#818cf8,#e879f9,#38bdf8);background-size:220% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:shine 5s linear infinite;filter:drop-shadow(0 0 14px rgba(56,189,248,.45))}
@keyframes shine{to{background-position:220% 0}}
.sub{margin:6px 0 0;color:#9fc7e8;font-size:13px;letter-spacing:3px}
.pill{display:inline-flex;align-items:center;gap:7px;margin:16px 0 2px;padding:6px 14px;border-radius:999px;background:rgba(34,229,132,.14);border:1px solid rgba(52,211,153,.5);color:#6ee7b7;font-size:12.5px;box-shadow:0 0 18px rgba(52,211,153,.25)}
.pill i{width:8px;height:8px;border-radius:50%;background:#22e584;box-shadow:0 0 10px #22e584;animation:pulse 1.6s ease-in-out infinite}
@keyframes pulse{0%,100%{transform:scale(1);opacity:1}50%{transform:scale(1.45);opacity:.55}}
.msg{color:#7dd3fc;margin:12px 0 0}
input{width:100%;padding:15px 16px;border-radius:15px;border:1px solid rgba(125,211,252,.5);background:rgba(2,12,28,.68);color:#eaf6ff;margin:18px 0 14px;font-size:16px;outline:none;transition:.25s}
input::placeholder{color:#7ea8c9}
input:focus{border-color:#22d3ee;box-shadow:0 0 0 3px rgba(34,211,238,.22),0 0 24px rgba(56,189,248,.55);background:rgba(3,20,42,.85)}
button{position:relative;width:100%;padding:15px;border-radius:15px;border:0;overflow:hidden;background:linear-gradient(120deg,#06b6d4,#2563eb 45%,#7c3aed);background-size:180% 100%;color:#fff;font-size:17px;font-weight:800;letter-spacing:6px;cursor:pointer;box-shadow:0 12px 30px rgba(37,99,235,.5),0 0 26px rgba(56,189,248,.45);transition:.25s;animation:shine 4s linear infinite}
button:hover{transform:translateY(-2px);box-shadow:0 16px 36px rgba(37,99,235,.6),0 0 36px rgba(168,85,247,.55)}
button:active{transform:translateY(0) scale(.985)}
button:after{content:"";position:absolute;top:0;left:-80%;width:55%;height:100%;background:linear-gradient(105deg,transparent,rgba(255,255,255,.55),transparent);transform:skewX(-20deg);animation:sweep 2.8s ease-in-out infinite}
@keyframes sweep{0%{left:-80%}55%,100%{left:130%}}
.pub{margin:20px 0 0}.pub a{color:#7dd3fc;text-decoration:none;font-size:14px;transition:.2s}.pub a:hover{color:#e0f2fe;text-shadow:0 0 12px rgba(56,189,248,.9)}
</style></head><body><div class="bg"></div><div class="gridbg"></div><div class="stars"></div><div class="card"><div class="logo-wrap"><div class="logo">🛡️</div></div><h1>PyMonitor</h1><p class="sub">服 务 监 控 平 台</p><p class="pill"><i></i>监控服务运行中</p>${msg?`<p class="msg">${esc(msg)}</p>`:``}<form method="post" action="/login"><input type="password" name="password" placeholder="管理员密码" autofocus><button>登录</button></form><p class="pub"><a href="/public">← 公开状态页</a></p></div></body></html>`;
}
function page(list,admin,cf={},view='',groups=[],events=[],msg=''){
  if(view==='offline')list=list.filter(m=>!m.up); const up=list.filter(m=>m.up).length, down=list.length-up;
  const avg=list.length?Math.round(list.reduce((a,m)=>a+(m.latency||0),0)/list.length):0;
  const rate=list.length?Math.round(up*100/list.length):0;
  const hasMysqlCfg=!!(store.mysqlUrl||process.env.MYSQL_URL||process.env.MYSQL_HOST);
  const sorted=view==='groups'?[...list].sort((a,b)=>(a.group||'').localeCompare(b.group||'')):list; let lastG=''; const cards=sorted.map(m=>{const gh=(view==='groups'&&(m.group||'默认分组')!==lastG)?`<h2 class="ghead" onclick="toggleGroup(this)" style="grid-column:1/-1;margin:8px 0 0;cursor:pointer"><i class="ico c4" style="display:inline-grid;vertical-align:middle;margin-right:8px">🧩</i>${esc(m.group||'默认分组')} <span style="font-size:14px;color:#7dd3fc">▼ 收起/展开</span></h2>`:''; lastG=m.group||'默认分组'; return gh+`<article class="mcard ${m.up?'up':'down'}"><div class="mtop"><div class="sym">${esc((m.name||'?')[0].toUpperCase())}<i></i></div><div class="mtitle"><h3>${esc(m.name)}</h3><a href="${esc(m.url)}" target="_blank">${esc(m.url)}</a><span class="pill">${m.up?'● 在线':'● 离线'}</span></div><div class="lat">${m.latency??'-'} ms</div></div><div class="metrics"><div><span>响应时间</span><b>${m.latency??'-'} ms</b></div><div><span>状态</span><b>${esc(m.msg||'未检测')}</b></div><div><span>最近检测</span><b>${m.checked?new Date(m.checked).toLocaleString('zh-CN'):'-'}</b></div></div><div class="hist">${(m.history||[]).map(h=>`<i class="${h}"></i>`).join('')}${'<i class="empty"></i>'.repeat(Math.max(0,36-(m.history||[]).length))}</div>${admin?`<form class="delform" method="post" action="/delete" onsubmit="return confirm('确定删除这个监控吗？')"><input type="hidden" name="url" value="${esc(m.url)}"><button class="del">删除</button></form>`:''}</article>`;}).join('');
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PyMonitor</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui;background:radial-gradient(900px 500px at 80% -10%,#1d4ed866,transparent),radial-gradient(700px 500px at 0 110%,#0ea5e955,transparent),linear-gradient(160deg,#0a1f3d,#061226);color:#eaf6ff;min-height:100vh}
.layout{display:flex}.side{width:190px;flex:none;min-height:100vh;padding:18px 12px;background:linear-gradient(180deg,rgba(10,22,48,.96),rgba(6,14,34,.96));border-right:1px solid rgba(96,165,250,.25);position:sticky;top:0;height:100vh}
.brand{display:flex;gap:9px;align-items:center;font-weight:800;padding:4px 8px 14px}.shield{width:30px;height:30px;display:grid;place-items:center;border-radius:9px;background:linear-gradient(135deg,#42e695,#16a66a);animation:bob 3s ease-in-out infinite}
.label{padding:2px 10px 6px;letter-spacing:.18em;font-size:10px;opacity:.65}
.nav a{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:12px;color:#eaf6ff;text-decoration:none;font-size:14px}
.nav a.active{background:rgba(37,99,235,.35)}
.ico{position:relative;width:30px;height:30px;flex:none;display:grid;place-items:center;font-style:normal;font-size:16px;border-radius:50%;isolation:isolate;animation:bob 2.8s ease-in-out infinite}
.ico::before{content:"";position:absolute;inset:0;border-radius:50%;z-index:-1;animation:spin 5s linear infinite}
.ico::after{content:"";position:absolute;inset:2px;border-radius:50%;background:rgba(6,18,38,.85);z-index:-1}
.c1::before{background:conic-gradient(#38bdf8,#2563eb,#38bdf8)}.c2::before{background:conic-gradient(#34d399,#059669,#34d399)}.c3::before{background:conic-gradient(#22d3ee,#0891b2,#22d3ee)}.c4::before{background:conic-gradient(#c084fc,#7c3aed,#c084fc)}.c5::before{background:conic-gradient(#fb7185,#e11d48,#fb7185)}.c6::before{background:conic-gradient(#fbbf24,#d97706,#fbbf24)}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes bob{0%,100%{transform:translateY(0) rotate(-4deg)}50%{transform:translateY(-2px) rotate(4deg)}}
.main{flex:1;padding:22px;min-width:0}h1{margin:0;font-size:30px}.sub{color:#9fc7e8;margin:6px 0 16px}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.stat{border-radius:18px;padding:18px;display:flex;gap:14px;align-items:center;border:1px solid rgba(125,211,252,.35)}
.s-total{background:linear-gradient(135deg,#123a7a,#0b2450)}.s-online{background:linear-gradient(135deg,#065f46,#052e22)}.s-offline{background:linear-gradient(135deg,#7f1d3a,#3b0a1c)}.s-lat{background:linear-gradient(135deg,#5b21b6,#2e1065)}
.sico{width:64px;height:64px;flex:none;border-radius:50%;display:grid;place-items:center;font-size:32px;background:radial-gradient(circle at 35% 30%,#7dd3fc,#2563eb);box-shadow:0 0 20px rgba(56,189,248,.7)}
.sico{font-size:36px;text-shadow:0 2px 10px rgba(0,0,0,.45)}
.g1{background:radial-gradient(circle at 32% 28%,#bae6fd,#0284c7 55%,#0c2a52);box-shadow:0 0 26px rgba(56,189,248,.9),inset 0 -8px 16px rgba(0,0,0,.35)}
.g2{background:radial-gradient(circle at 32% 28%,#bbf7d0,#059669 55%,#052e22);box-shadow:0 0 26px rgba(52,211,153,.9),inset 0 -8px 16px rgba(0,0,0,.35)}
.g3{background:radial-gradient(circle at 32% 28%,#fecaca,#dc2626 55%,#450a0a);box-shadow:0 0 26px rgba(248,113,113,.9),inset 0 -8px 16px rgba(0,0,0,.35)}
.g4{background:radial-gradient(circle at 32% 28%,#fde68a,#d97706 55%,#451a03);box-shadow:0 0 26px rgba(251,191,36,.9),inset 0 -8px 16px rgba(0,0,0,.35)}
.sico{position:relative}.sico::after{content:"";position:absolute;inset:-6px;border-radius:50%;border:2px dashed rgba(125,211,252,.8);animation:spin 6s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}.sico{animation:bob 2.2s ease-in-out infinite,glow 2.8s ease-in-out infinite}@keyframes glow{0%,100%{filter:drop-shadow(0 0 4px #38bdf8)}50%{filter:drop-shadow(0 0 14px #f0abfc)}}.stat small{color:#bcd9f5}.stat b{font-size:32px;display:block;line-height:1.1}
.rate{margin-top:14px;border-radius:18px;padding:18px;background:rgba(14,42,80,.85);border:1px solid rgba(56,189,248,.4);display:flex;gap:18px;align-items:center}
.ring{width:96px;height:96px;flex:none;border-radius:50%;display:grid;place-items:center;background:conic-gradient(#38bdf8 ${rate}%,rgba(255,255,255,.12) 0);box-shadow:0 0 24px rgba(56,189,248,.5)}
.ring div{width:74px;height:74px;border-radius:50%;background:#081a36;display:grid;place-items:center;text-align:center}.ring b{font-size:22px}.ring span{font-size:11px;color:#9fc7e8}
.srv,.proxy{margin-top:14px;border-radius:18px;padding:18px;border:1px solid rgba(56,189,248,.45);background:radial-gradient(rgba(96,165,250,.3) 1.2px,transparent 1.3px),linear-gradient(135deg,rgba(14,42,80,.94),rgba(8,25,52,.96));background-size:22px 22px,100% 100%}
.globe{font-size:28px;width:56px;height:56px;display:grid;place-items:center;border-radius:50%;flex:none;position:relative;box-shadow:0 0 18px #38bdf866,inset 0 2px 8px #ffffff55;animation:bob 3s ease-in-out infinite}
.globe::after{content:'';position:absolute;inset:-5px;border-radius:50%;border:2px dashed #7dd3fc88;animation:spin 9s linear infinite}
.globe.srv-ico{background:radial-gradient(circle at 32% 28%,#6ee7b7,#0ea5e9 55%,#1d4ed8)}
.globe.web-ico{background:radial-gradient(circle at 32% 28%,#f0abfc,#8b5cf6 55%,#2563eb);box-shadow:0 0 18px #a78bfa66,inset 0 2px 8px #ffffff55}
.globe.web-ico::after{border-color:#c4b5fd88;animation-direction:reverse}
form{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}input{padding:12px 14px;border-radius:12px;border:1px solid rgba(125,211,252,.5);background:rgba(2,12,28,.75);color:#eaf6ff;flex:1;min-width:140px}
button{padding:12px 16px;border-radius:12px;border:0;background:#2563eb;color:#fff;cursor:pointer;font-weight:700}.del{background:transparent;color:#fb7185;padding:6px}
.grid{display:grid;gap:14px;margin-top:16px}.mcard{background:rgba(10,28,56,.9);border:1px solid rgba(52,211,153,.45);border-radius:18px;padding:16px;box-shadow:0 0 18px rgba(16,185,129,.18)}
.mcard.down{border-color:rgba(251,113,133,.55);box-shadow:0 0 18px rgba(225,29,72,.2)}
.mtop{display:flex;gap:12px;align-items:center}.sym{position:relative;width:52px;height:52px;flex:none;border-radius:50%;display:grid;place-items:center;font-size:22px;font-weight:800;background:radial-gradient(circle at 35% 30%,#2dd4bf,#0f766e)}
.sym i{position:absolute;right:1px;bottom:3px;width:11px;height:11px;border-radius:50%;background:#22e584;border:2px solid #081a36}.down .sym i{background:#ff4d6d}
.mtitle{flex:1;min-width:0}.mtitle h3{margin:0}.mtitle a{color:#7dd3fc;font-size:12px;word-break:break-all}.pill{display:inline-block;margin-top:5px;padding:3px 9px;border-radius:999px;background:rgba(34,229,132,.15);color:#34d399;font-size:12px}.down .pill{background:rgba(255,77,109,.15);color:#fb7185}
.lat{font-size:20px;font-weight:800;color:#7dd3fc}.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:14px}.metrics span{display:block;color:#9fc7e8;font-size:12px}.metrics b{font-size:13px}.hist{display:flex;gap:2px;margin-top:12px}.hist i{flex:1;height:18px;border-radius:3px;background:#22e584}.hist i.down{background:#ff4d6d}.hist i.empty{background:rgba(255,255,255,.12)}
@media(max-width:700px){.side{width:84px;padding:14px 6px}.brand span,.label{display:none}.nav a{flex-direction:column;gap:4px;padding:10px 2px;font-size:11px;text-align:center}.main{padding:14px}.stats{grid-template-columns:1fr 1fr}.stat b{font-size:24px}.sico{width:52px;height:52px;font-size:26px}}
${view==='public'?'#setpanel,#setbtn,form,.proxy,#q,#clock{display:none!important}':''}.delform{opacity:.25;transition:opacity .3s;pointer-events:none}.mcard:hover .delform,.mcard:focus-within .delform{opacity:1;pointer-events:auto}@media(hover:none){.mcard:active .delform{opacity:1;pointer-events:auto}}</style></head><body><div class="layout">
<aside class="side"><div class="brand"><div class="shield">🛡️</div><span>PyMonitor</span></div><div class="label">MONITORING</div>
<nav class="nav">
<a class="active" href="/"><i class="ico c1">🧭</i><span>总览仪表盘</span></a>
<a href="/public"><i class="ico c2">🌐</i><span>公开状态页</span></a>
<a href="/"><i class="ico c3">📡</i><span>监控项目</span></a>
<a href="/?view=groups"><i class="ico c4">🗂️</i><span>监控分组</span></a>
<a href="/?view=offline"><i class="ico c5">⚠️</i><span>故障事件</span></a>
</nav></aside>
<main class="main"><div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px"><input id="q" placeholder="🔍 搜索监控项目…" style="flex:1"><span id="clock" style="align-self:center;color:#9fc7e8"></span></div><h1>${view==='public'?'公开状态页':view==='groups'?'监控分组':view==='offline'?'故障事件':'运行总览'}<span style="color:#38bdf8">.</span></h1><div class="sub">实时掌握所有服务的运行状态 · 每分钟自动检测</div>${msg?`<div style="margin:10px 0;padding:12px;border-radius:12px;background:rgba(37,99,235,.35);border:1px solid rgba(125,211,252,.5)">${esc(msg)}</div>`:''}
${admin?`<form method="post" action="/add"><input name="name" placeholder="名称" required><input name="url" placeholder="https://example.com 或 MySQL 只填 host:3306（不要带账号密码）" required><select name="type" style="padding:12px;border-radius:12px;background:rgba(2,12,28,.85);color:#eaf6ff;border:1px solid rgba(125,211,252,.5)"><option value="http">HTTP</option><option value="https" selected>HTTPS</option><option value="tcp">TCP</option><option value="mysql">MYSQL</option><option value="mariadb">MARIADB</option><option value="ping">PING</option></select><select name="group" style="padding:12px;border-radius:12px;background:rgba(2,12,28,.85);color:#eaf6ff;border:1px solid rgba(125,211,252,.5)"><option value="默认分组">默认分组</option>${[...new Set([...groups,...list.map(m=>m.group||'默认分组')])].filter(g=>g!=='默认分组').map(g=>`<option value="${esc(g)}">${esc(g)}</option>`).join('')}</select><input name="codes" placeholder="有效状态码 200-399" value="200-399" style="max-width:170px"><button>＋ 添加监控</button></form><form method="post" action="/check"><button>立即检测</button></form>`
:``}
<div id="setbtn" style="position:fixed;left:14px;bottom:14px;z-index:50"><button type="button" style="border-radius:999px;box-shadow:0 0 18px rgba(56,189,248,.6)" onclick="var e=document.getElementById('setpanel');e.style.display=e.style.display==='none'?'block':'none';if(e.style.display==='block'&&typeof HAS_MYSQL!=='undefined'&&HAS_MYSQL&&typeof loadBackups==='function')loadBackups();">⚙️ 设置</button></div>
<div class="srv" id="setpanel" style="display:none;position:fixed;left:14px;bottom:66px;z-index:49;width:min(340px,calc(100vw - 28px));max-height:70vh;overflow:auto;line-height:1.6"><style>#setpanel button{padding:6px 10px;font-size:13px;margin:2px}#setpanel .row{margin:8px 0}#setpanel .lab{color:#9fc7e8;font-size:12px;display:block;margin-bottom:4px}#setpanel .acc{margin-top:10px;border:1px solid rgba(56,189,248,.45);border-radius:14px;background:rgba(8,25,52,.65);overflow:hidden}#setpanel .acchead{width:100%;margin:0;padding:12px 14px;display:flex;justify-content:space-between;align-items:center;background:linear-gradient(135deg,rgba(37,99,235,.45),rgba(14,42,80,.35));color:#eaf6ff;font-size:14px;border-radius:0;text-align:left}#setpanel .acchead:active{filter:brightness(1.25)}#setpanel .chev{transition:transform .25s;color:#7dd3fc;font-size:16px}#setpanel .acc.open .chev{transform:rotate(180deg)}#setpanel .accbody{display:none;padding:4px 12px 12px}#setpanel .acc.open .accbody{display:block;animation:accin .25s ease}@keyframes accin{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}</style><b>⚙️ 设置</b><div class="acc"><button type="button" class="acchead" onclick="toggleAcc(this)"><span>🎨 外观 · 字体 / 皮肤</span><span class="chev">▾</span></button><div class="accbody"><div class="row"><span class="lab">字体大小 <span id="fontval"></span></span><input type="range" min="0.7" max="1.6" step="0.05" id="fontslider" style="width:100%" oninput="setFont(this.value)"><div style="display:flex;justify-content:space-between;font-size:11px;color:#9fc7e8"><span>超小</span><span>中</span><span>超大</span></div></div><div class="row"><span class="lab">皮肤颜色 <span id="skinval">军蓝</span></span><input type="range" min="0" max="5" step="1" id="skinslider" style="width:100%" oninput="setSkinIdx(this.value)"><div style="display:flex;justify-content:space-between;font-size:11px;color:#9fc7e8"><span>军蓝</span><span>夜间</span><span>星云紫</span><span>翡翠绿</span><span>胭脂红</span><span>琥珀金</span></div></div></div></div><div class="acc"><button type="button" class="acchead" onclick="toggleAcc(this)"><span>🔑 修改管理员密码</span><span class="chev">▾</span></button><div class="accbody"><form method="post" action="/changepassword"><input type="password" name="current" placeholder="当前密码" required style="width:100%;margin:6px 0"><input type="password" name="newpass" placeholder="新密码（至少4位）" required minlength="4" style="width:100%;margin:6px 0"><input type="password" name="confirm" placeholder="再输一次新密码" required style="width:100%;margin:6px 0"><button>修改密码</button></form><div style="color:#9fc7e8;font-size:12px">改后需用新密码重新登录。</div></div></div><div class="acc"><button type="button" class="acchead" onclick="toggleAcc(this)"><span>✈️ 电报故障推送</span><span class="chev">▾</span></button><div class="accbody"><form method="post" action="/tg"><input name="token" placeholder="Bot Token" style="width:100%;margin:6px 0"><input name="chat" placeholder="Chat ID" style="width:100%;margin:6px 0"><button>保存电报推送</button></form><form method="post" action="/tgtest"><button>发送测试消息</button></form><div style="color:#9fc7e8;font-size:12px">故障/恢复时推送到电报，留空保存可关闭。</div></div></div>
<div class="acc" id="acc-mysql"><button type="button" class="acchead" onclick="toggleAcc(this)"><span>🗄️ MySQL 远程备份与恢复</span><span class="chev">▾</span></button><div class="accbody"><div style="color:#9fc7e8;font-size:12px">${store.mysqlUrl?'✅ 已保存远程 MySQL 地址':'还没填远程 MySQL 地址，填好保存后就能远程备份'}<br>格式：mysql://账号:密码@主机:3306/数据库名</div><form method="post" action="/mysql-config"><input type="password" name="mysqlUrl" placeholder="粘贴 MYSQL_URL 远程地址" autocomplete="off" style="width:100%;margin:6px 0"><button type="submit" onclick="this.textContent='保存中…'">💾 保存 MySQL 地址</button></form><form method="post" action="/mysql-backup"><button type="submit" onclick="this.textContent='备份中…'">⬆️ 一键备份到 MySQL</button></form><div style="margin-top:10px;padding:10px;border:1px solid rgba(52,211,153,.55);border-radius:12px;background:rgba(6,40,32,.45)"><b style="color:#6ee7b7">MySQL 备份历史</b><div style="color:#9fc7e8;font-size:12px;margin:4px 0">保存配置后自动展示最近10条。下面下拉选择要恢复的备份，再点恢复按钮。</div><div id="backuplist">${hasMysqlCfg?'<div style="color:#9fc7e8;font-size:12px">⏳ 正在自动加载备份列表…</div>':'<div style="color:#9fc7e8;font-size:12px">先在上面填 MySQL 地址并保存，保存后这里自动出最近10条。</div>'}</div><button type="button" onclick="loadBackups(this,true)" style="margin-top:6px;background:rgba(37,99,235,.55)">🔄 刷新备份列表</button></div><script>
const HAS_MYSQL=${hasMysqlCfg?'true':'false'};let backupsLoaded=false,backupsLoading=false;
function escHtml(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}
function toggleSettings(){const e=document.getElementById('setpanel');const open=e.style.display==='none';e.style.display=open?'block':'none';if(open&&HAS_MYSQL&&!backupsLoaded)loadBackups();}
async function loadBackups(btn,force){
  const box=document.getElementById('backuplist');if(!box||backupsLoading)return;
  if(backupsLoaded&&!force)return;
  backupsLoading=true;const old=btn?btn.textContent:'';if(btn)btn.textContent='加载中…';
  box.innerHTML='<div style="color:#9fc7e8;font-size:12px">⏳ 正在加载最近10条备份…</div>';
  try{
    const r=await fetch('/mysql-backups');const j=await r.json();
    if(!r.ok)throw new Error(j.error||'加载失败');
    backupsLoaded=true;
    if(!j.backups.length){box.innerHTML='<div style="color:#9fc7e8;font-size:12px">MySQL 里还没有备份，先点上面「一键备份到 MySQL」。</div>';return;}
    const rows=j.backups.map(function(b){
      return '<div style="display:flex;justify-content:space-between;gap:8px;padding:6px 2px;border-bottom:1px solid rgba(125,211,252,.18);font-size:12px">'
      +'<span>'+escHtml(b.timeText||'')+' · '+escHtml(b.count)+' 条记录</span><strong style="color:#6ee7b7">'+escHtml(b.shortId||'')+'</strong></div>';
    }).join('');
    const opts=j.backups.map(function(b){
      return '<option value="'+escHtml(b.key)+'">'+escHtml(b.timeText||'')+' · '+escHtml(b.count)+' 条 · '+escHtml(b.shortId||'')+'</option>';
    }).join('');
    box.innerHTML='<div style="margin:6px 0">'+rows+'</div>'
      +'<form id="restoreform" method="post" action="/mysql-restore">'
      +'<label style="display:block;color:#9fc7e8;font-size:12px;margin:8px 0 4px">选择要恢复的备份</label>'
      +'<select name="backupKey" required style="width:100%;padding:12px;border-radius:12px;background:rgba(2,12,28,.9);color:#eaf6ff;border:1px solid rgba(52,211,153,.6);font-size:14px">'+opts+'</select>'
      +'<button id="restorebtn" type="submit" style="width:100%;margin-top:8px;padding:13px;font-size:16px;background:linear-gradient(135deg,#059669,#22c55e);box-shadow:0 0 14px rgba(34,197,94,.55)">⬇️ 从 MySQL 恢复选中备份</button></form>';
    const rf=document.getElementById('restoreform');
    if(rf)rf.addEventListener('submit',function(ev){const sel=rf.backupKey;if(!confirm('恢复会替换当前数据，确定恢复选中的备份吗？\\n'+sel.options[sel.selectedIndex].text)){ev.preventDefault();return;}const b=document.getElementById('restorebtn');if(b)b.textContent='恢复中…';});
  }catch(e){
    box.innerHTML='<div style="color:#fda4af;font-size:12px">❌ 备份列表加载失败：'+escHtml(e.message||e)+'</div>';
  }finally{backupsLoading=false;if(btn)btn.textContent=old||'🔄 刷新备份列表';}
}
if(HAS_MYSQL)loadBackups();
if(new URLSearchParams(location.search).get('settings')==='mysql'){document.getElementById('setpanel').style.display='block';var am=document.getElementById('acc-mysql');if(am)am.classList.add('open');if(HAS_MYSQL)loadBackups();}
</script></div></div>
<div class="acc"><button type="button" class="acchead" onclick="toggleAcc(this)"><span>💾 数据备份</span><span class="chev">▾</span></button><div class="accbody"> <a href="/backup" style="color:#7dd3fc">导出备份 JSON</a>
<div style="margin:6px 0"><input type="file" id="impfile" accept=".json,application/json" style="width:100%"><button type="button" onclick="importFile()">📂 从本地文件恢复</button></div>
<script>async function importFile(){const f=document.getElementById('impfile').files[0];if(!f){alert('先选备份文件');return}const t=await f.text();const fd=new FormData();fd.append('data',t);const r=await fetch('/restore',{method:'POST',body:fd});alert(r.ok?'恢复成功':'恢复失败');location.reload()}</script>
<form method="post" action="/restore" style="display:flex;gap:8px;margin-top:8px"><input name="data" placeholder="粘贴备份 JSON 恢复"><button>恢复</button></form>
<div style="color:#9fc7e8;font-size:12px;margin-top:6px">支持 MySQL 备份与恢复：配置 MYSQL_URL 后一键备份/恢复；未配置时用本地 backup.json 兜底。</div></div></div></div>
<script>
function toggleAcc(h){var c=h.parentElement,was=c.classList.contains('open');document.querySelectorAll('#setpanel .acc.open').forEach(function(x){x.classList.remove('open')});if(!was)c.classList.add('open')}
function setFont(z){document.body.style.zoom=z;localStorage.pmfont=z}
function setSkin(f){document.body.style.filter=f;localStorage.pmskin=f}const SKINS=[['军蓝',''],['夜间','brightness(.75)'],['星云紫','hue-rotate(45deg)'],['翡翠绿','hue-rotate(90deg)'],['胭脂红','hue-rotate(140deg)'],['琥珀金','hue-rotate(190deg)']];function setSkinIdx(i){setSkin(SKINS[i][1]);document.getElementById('skinval').textContent=SKINS[i][0]}
if(localStorage.pmfont)document.body.style.zoom=localStorage.pmfont;
if(localStorage.pmskin)document.body.style.filter=localStorage.pmskin;
setInterval(()=>{const c=document.getElementById('clock');if(c)c.textContent=new Date().toLocaleString('zh-CN',{hour12:false})},1000);
document.getElementById('q').addEventListener('input',e=>{const v=e.target.value.toLowerCase();document.querySelectorAll('.mcard').forEach(c=>c.style.display=c.textContent.toLowerCase().includes(v)?'':'none')});
</script>
<div class="stats">
<div class="stat s-total"><div class="sico g1">🛡️</div><div><small>监控项目</small><b>${list.length}</b><small>已配置项目</small></div></div>
<div class="stat s-online"><div class="sico g2">💓</div><div><small>在线服务</small><b>${up}</b><small>最近一次检测正常</small></div></div>
<div class="stat s-offline"><div class="sico g3">🔥</div><div><small>离线服务</small><b>${down}</b><small>需要关注</small></div></div>
<div class="stat s-lat"><div class="sico g4">🚀</div><div><small>平均响应</small><b>${avg} ms</b><small>在线项目平均值</small></div></div>
</div>
<section class="rate"><div class="ring"><div><div><b>${rate}%</b><br><span>在线率</span></div></div></div><div><h2 style="margin:0">整体在线率</h2><p style="color:#9fc7e8">${up} / ${list.length} 个服务在线</p></div><div id="weather" style="margin-left:auto;text-align:center"><div style="font-size:52px;animation:bob 2.2s ease-in-out infinite">🌤️</div><div style="color:#9fc7e8;font-size:12px">${flagImg(cf.country)} ${esc(cf.country||'')} ${esc(cf.city||'')} Weather</div></div></section>
<script>fetch('https://api.open-meteo.com/v1/forecast?latitude=${cf.latitude||-33.86}&longitude=${cf.longitude||151.2}&current=temperature_2m,weather_code').then(r=>r.json()).then(d=>{const c=d.current||{};const icons={0:'☀️',1:'🌤️',2:'⛅',3:'☁️',45:'🌫️',51:'🌦️',61:'🌧️',71:'🌨️',80:'🌦️',95:'⛈️'};document.getElementById('weather').innerHTML='<div style="font-size:54px;animation:bob 2.2s ease-in-out infinite">'+(icons[c.weather_code]||'🌤️')+'</div><b>'+(c.temperature_2m??'-')+'°C</b><div style="color:#9fc7e8;font-size:12px">${flagImg(cf.country)} ${esc(cf.country||'')} ${esc(cf.city||'')}</div>';}).catch(()=>{});</script>
<section class="srv"><div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap"><div style="position:relative;flex:none;width:76px;height:76px;border-radius:50%;display:grid;place-items:center;background:radial-gradient(circle at 32% 28%,#6ee7b7,#0ea5e9 55%,#1d4ed8);box-shadow:0 0 24px rgba(56,189,248,.75),inset 0 2px 10px rgba(255,255,255,.45);animation:bob 3s ease-in-out infinite"><span style="position:absolute;inset:-6px;border-radius:50%;border:2px dashed rgba(125,211,252,.75);animation:spin 9s linear infinite"></span>${/^[A-Za-z]{2}$/.test(cf.country||'')?`<img src="https://flagcdn.com/w160/${esc(String(cf.country).toLowerCase())}.png" alt="${esc(String(cf.country).toUpperCase())}" style="width:52px;height:auto;border-radius:7px;box-shadow:0 4px 14px rgba(0,0,0,.5);border:1px solid rgba(255,255,255,.55)">`:'<span style="font-size:34px">🌐</span>'}</div><div style="flex:1;min-width:200px"><small style="color:#34d399;letter-spacing:.14em">● ONLINE · 当前节点</small><h2 style="margin:5px 0 7px;font-size:25px">${esc(cf.countryName||cf.country||'自动识别中')}${cf.city?` <span style="color:#7dd3fc">· ${esc(cf.city)}</span>`:''}</h2><div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"><span style="display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;background:rgba(37,99,235,.35);border:1px solid rgba(125,211,252,.55);color:#dbeafe;font-size:13px">${flagImg(cf.country)} ${esc(String(cf.country||'--').toUpperCase())}${cf.region?` · ${esc(cf.region)}`:''}</span>${cf.ip?`<span style="padding:5px 11px;border-radius:999px;background:rgba(6,95,70,.45);border:1px solid rgba(52,211,153,.55);color:#a7f3d0;font-size:13px;font-family:ui-monospace,monospace">IP ${esc(cf.ip)}</span>`:''}${cf.isp?`<span style="color:#9fc7e8;font-size:12.5px">${esc(cf.isp)}</span>`:''}</div></div></div></section>
<section class="proxy"><div style="display:flex;gap:14px;align-items:center"><div class="globe web-ico">🌐</div><div><h2 style="margin:0">支持 Web 网络功能</h2><div style="color:#9fc7e8">通过本服务器访问网页 · 登录后可用</div></div></div>
<form id="pf" method="get" action="/webproxy"><input id="pu" name="url" placeholder="输入网址，如 example.com"><button>浏览 →</button></form>

</section>

${view==='groups'&&admin?`<form method="post" action="/addgroup" style="margin-top:14px"><input name="group" placeholder="新分组名称，如 alwaysdata" required><button>＋ 创建分组</button></form><p style="color:#9fc7e8">创建后，添加监控时分组填这个名字即可归到该组。</p>`:''}
<div class="grid">${cards}${view==='offline'?`<div class="srv" style="grid-column:1/-1"><b>⚠️ 故障事件详情</b><div style="display:grid;grid-template-columns:90px 1fr 90px;gap:6px;margin-top:10px;color:#7dd3fc;font-size:12px"><span>状态</span><span>项目 / 时间</span><span>状态码</span></div>${events.length?events.map((e,i)=>{let rec='';if(e.kind==='故障'){const r=events.slice(0,i).find(x=>x.url===e.url&&x.kind==='恢复'&&x.ts>e.ts);rec=r?`恢复 ${new Date(r.ts).toLocaleString('zh-CN')} · 持续 ${Math.max(1,Math.round((r.ts-e.ts)/60000))} 分钟`:'未恢复';}return `<div style="display:grid;grid-template-columns:90px 1fr 90px;gap:6px;padding:8px 0;border-top:1px solid rgba(125,211,252,.15);align-items:start"><span>${e.kind==='故障'?'🔴 故障':'✅ 恢复'}</span><span><b>${esc(e.name||'')}</b><br><span style="color:#9fc7e8;font-size:12px;word-break:break-all">${esc(e.url||'')}</span><br><span style="color:#9fc7e8;font-size:12px">${new Date(e.ts).toLocaleString('zh-CN')}${rec?' · '+rec:''}</span></span><span>HTTP ${e.code||'-'}</span></div>`}).join(''):'<div style="color:#9fc7e8;margin-top:8px">暂无故障事件记录</div>'}</div>`:''}${view==='groups'?groups.filter(g=>!list.some(m=>(m.group||'默认分组')===g)).map(g=>`<h2 style="grid-column:1/-1">🗂️ ${esc(g)}</h2><p style="color:#9fc7e8">暂无监控</p>`).join(''):''}${!cards?'<p style="color:#9fc7e8">暂无监控，登录后添加。</p>':''}</div>
</main></div><script>function toggleGroup(h){let n=h.nextElementSibling;while(n&&!n.classList.contains('ghead')){n.style.display=n.style.display==='none'?'':'none';n=n.nextElementSibling;}}</script></body></html>`;
}function send(res,code,body,type='text/html;charset=utf-8',headers={}){
  res.writeHead(code,{'Content-Type':type,...headers});res.end(body);
}
function readBody(req){return new Promise(r=>{let b='';req.on('data',c=>{b+=c;if(b.length>5e6)req.destroy()});req.on('end',()=>r(b));});}
async function parseForm(req){
  const ct=req.headers['content-type']||''; const raw=await readBody(req);
  if(ct.includes('multipart/form-data')){
    // 简易解析：只取 data 字段（本地文件恢复用 fetch FormData 发 data 文本）
    const m=raw.match(/name="data"\r\n\r\n([\s\S]*?)\r\n--/);
    return new Map([['data',m?m[1]:'']]);
  }
  return new URLSearchParams(raw);
}
const server=http.createServer(async(req,res)=>{
  try{
    const u=new URL(req.url,'http://localhost');
    if(u.pathname==='/login'&&req.method==='GET')return send(res,200,loginPage(u.searchParams.get('msg')||''));
    if(u.pathname==='/login'&&req.method==='POST'){
      const f=await parseForm(req);
      if(f.get('password')===adminPassword())
        return send(res,302,'','text/plain',{Location:'/', 'Set-Cookie':`pm_auth=${encodeURIComponent(adminPassword())}; Path=/; HttpOnly; Max-Age=2592000`});
      return send(res,401,'密码错误','text/plain;charset=utf-8');
    }
    if(u.pathname==='/logout')return send(res,302,'','text/plain',{Location:'/login','Set-Cookie':'pm_auth=; Path=/; Max-Age=0'});
    if(u.pathname==='/public'||u.pathname==='/status')return send(res,200,publicPage(store.monitors));
    if(u.pathname==='/mysql-backups'){
      if(!authed(req))return send(res,401,JSON.stringify({error:'请先登录'}),'application/json;charset=utf-8');
      try{return send(res,200,JSON.stringify({backups:await listMysqlBackups()}),'application/json;charset=utf-8');}
      catch(e){return send(res,500,JSON.stringify({error:String(e.message||e).slice(0,240)}),'application/json;charset=utf-8');}
    }
    if(u.pathname==='/backup'){
      if(!authed(req))return send(res,401,'请先登录','text/plain;charset=utf-8');
      return send(res,200,JSON.stringify({...store,adminPassword:undefined,mysqlUrl:undefined},null,2),'application/json',{'Content-Disposition':'attachment; filename="pymonitor-backup.json"'});
    }
    if(u.pathname==='/webproxy'){
      if(!authed(req))return send(res,401,'请先登录后再用','text/plain;charset=utf-8');
      let t=u.searchParams.get('url')||''; if(t&&!/^https?:\/\//.test(t))t='https://'+t;
      try{const x=new URL(t);return send(res,302,'','text/plain',{Location:'/p/'+x.protocol.slice(0,-1)+'/'+x.host+x.pathname+x.search});}
      catch(e){return send(res,400,'网址不对','text/plain;charset=utf-8');}
    }
    if(u.pathname.startsWith('/p/')){ // 支持 Web 网络功能 /p/https/host/path
      if(!authed(req))return send(res,401,'请先登录','text/plain;charset=utf-8');
      const m=u.pathname.match(/^\/p\/(https?)\/(.+)$/); if(!m)return send(res,400,'bad','text/plain');
      const target=`${m[1]}://${m[2]}${u.search}`;
      const r=await fetch(target,{headers:{'User-Agent':req.headers['user-agent']||'Mozilla/5.0','Accept-Language':'zh-CN,zh;q=0.9'}});
      const ct=r.headers.get('Content-Type')||'text/html';
      if(ct.includes('text/html')){
        let html=await r.text(); const base=new URL(target);
        const px=v=>{try{const x=new URL(v,base);return '/p/'+x.protocol.slice(0,-1)+'/'+x.host+x.pathname+x.search;}catch(e){return v;}};
        html=html.replace(/<base[^>]*>/gi,'');
        html=html.replace(/(href|src|action)=(["'])([^"']+)\2/gi,(a,at,q,v)=>/^(#|data:|javascript:|mailto:)/i.test(v)?a:`${at}=${q}${px(v)}${q}`);
        html=html.replace(/url\((["']?)([^)"']+)\1\)/gi,(a,q,v)=>/^data:/i.test(v)?a:`url(${q}${px(v)}${q})`);
        return send(res,r.status,html,ct);
      }
      const buf=Buffer.from(await r.arrayBuffer());
      return send(res,r.status,buf,ct);
    }
    if(req.method==='POST'){
      if(!authed(req))return send(res,401,'请先登录','text/plain;charset=utf-8');
      const f=await parseForm(req); let msg='';
      if(u.pathname==='/add'){
        let url=String(f.get('url')||'').trim(); const type=String(f.get('type')||'https');
        if((type==='http'||type==='https')&&!/^https?:\/\//.test(url))url=type+'://'+url;
        if(['tcp','mysql','mariadb','ping'].includes(type))url=cleanHostPort(url);
        if(url)store.monitors.push({name:String(f.get('name')||'监控'),url,type,group:String(f.get('group')||'默认分组'),codes:String(f.get('codes')||'200-399')});
        save(); runChecks();
      }
      else if(u.pathname==='/changepassword'){
        const cur=String(f.get('current')||''),np=String(f.get('newpass')||''),cf=String(f.get('confirm')||'');
        if(cur!==adminPassword())msg='❌ 当前密码不对';
        else if(np.length<4)msg='❌ 新密码至少4位';
        else if(np!==cf)msg='❌ 两次新密码不一致';
        else{store.adminPassword=np;save();return send(res,302,'','text/plain',{Location:'/login?msg='+encodeURIComponent('✅ 密码已修改，请用新密码重新登录'),'Set-Cookie':'pm_auth=; Path=/; Max-Age=0'});}
      }
      else if(u.pathname==='/tg'){store.tg={token:String(f.get('token')||'').trim(),chat:String(f.get('chat')||'').trim()};save();}
      else if(u.pathname==='/tgtest'){
        const tk=store.tg.token||process.env.TG_TOKEN,ch=store.tg.chat||process.env.TG_CHAT;
        if(!tk||!ch)msg='❌ 还没保存 Bot Token / Chat ID，先在设置里填好保存，再点测试。';
        else{try{const r=await fetch(`https://api.telegram.org/bot${tk}/sendMessage`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({chat_id:ch,text:'✅ PyMonitor 电报推送测试成功'})});const j=await r.json().catch(()=>({}));msg=j.ok?'✅ 测试消息已发出，去电报看看收到没。':`❌ 电报拒绝了：${j.description||('HTTP '+r.status)}`;}catch(e){msg='❌ 连不上电报接口：'+String(e.message||e).slice(0,120);}}
      }
      else if(u.pathname==='/mysql-config'){const v=String(f.get('mysqlUrl')||'').trim();try{parseMysqlUrl(v);}catch(e){msg='❌ '+e.message;}if(!msg){store.mysqlUrl=v;save();msg='✅ MySQL 地址已保存，下面已自动列出最近10条备份，选一条恢复';}}
      else if(u.pathname==='/mysql-backup'){try{msg=await backupToMysql();}catch(e){msg='❌ MySQL 备份失败：'+String(e.message||e).slice(0,160);}}
      else if(u.pathname==='/mysql-restore'){try{msg=await restoreFromMysql(String(f.get('backupKey')||'')||undefined);runChecks();}catch(e){const m=String(e.message||e);msg='❌ MySQL 恢复失败：'+m.slice(0,240);}}
      else if(u.pathname==='/restore'){
        try{const value=normalizeRestored(JSON.parse(String(f.get('data')||'[]')));
          if(value.monitors.length){store={...store,monitors:sanitize(value.monitors),groups:value.groups,tg:value.tg,events:value.events};save();msg=`✅ 恢复成功 ${store.monitors.length} 个监控`;}
          else msg='❌ 恢复失败：备份里没有监控数据';
        }catch(e){msg='❌ 恢复失败：文件格式不对';}
      }
      else if(u.pathname==='/addgroup'){const g=String(f.get('group')||'').trim();if(g&&!store.groups.includes(g))store.groups.push(g);save();}
      else if(u.pathname==='/codes'){store.monitors=store.monitors.map(m=>m.url===String(f.get('url'))?{...m,codes:String(f.get('codes')||'200-399'),alerted:false}:m);save();runChecks();}
      else if(u.pathname==='/delete'){store.monitors=store.monitors.filter(m=>m.url!==String(f.get('url')));save();}
      else if(u.pathname==='/check'){await runChecks();}
      const dest=u.pathname==='/addgroup'?'/?view=groups':(u.pathname==='/mysql-config'?'/?settings=mysql':'/');
      return send(res,302,'','text/plain',{Location:dest+(msg?(dest.includes('?')?'&':'?')+'msg='+encodeURIComponent(msg):'')});
    }
    if(u.pathname==='/'&&!authed(req))return send(res,302,'','text/plain',{Location:'/login'});
    if(u.pathname==='/'){
      const view=u.searchParams.get('view')||'';
      if(view==='public')return send(res,200,publicPage(store.monitors));
      const cf=await serverInfo();
      return send(res,200,page(store.monitors,authed(req),cf,view,store.groups,store.events.slice(0,50),u.searchParams.get('msg')||''));
    }
    return send(res,404,'Not Found','text/plain');
  }catch(e){console.error(e);return send(res,500,'服务器错误：'+esc(e.message),'text/plain;charset=utf-8');}
});
server.listen(PORT,async()=>{
  console.log(`PyMonitor Node 版运行中 http://localhost:${PORT}`);
  if(!process.env.ADMIN_PASSWORD&&!store.adminPassword)console.log('⚠️ 未设置 ADMIN_PASSWORD，默认密码 admin，请尽快在设置里修改');
  // 本地无数据且配了 MySQL 时自动恢复
  if(!store.monitors.length&&mysqlConfig()){
    try{console.log(await restoreFromMysql());}catch(e){console.log('MySQL 自动恢复跳过：'+e.message);}
  }
  runChecks();
  setInterval(runChecks,60*1000); // 每分钟检测
  setInterval(()=>{backupToMysql().then(m=>console.log('每日备份：'+m)).catch(e=>console.log('每日备份失败：'+e.message));},24*3600*1000);
});
