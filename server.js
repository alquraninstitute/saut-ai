'use strict';
/* SAUT AI Tool — MEEM Online Academy. Zero-dependency Node service.
   Transcription (Gemini) + accounts + transcript sync + admin + quotas.
   Database: JSON file in DATA_DIR (Render disk or local ./data).
   NOTE: Render free tier disk is ephemeral — accounts/transcripts reset on
   redeploy unless a persistent disk is attached. Guest mode always works
   with browser-local history. Audio is never written to disk or logged.
   Secrets only from environment: GEMINI_API_KEY, ADMIN_PIN. */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const API_KEY = process.env.GEMINI_API_KEY || '';
const MODEL = process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite';
const API_BASE = (process.env.GEMINI_API_BASE || 'https://generativelanguage.googleapis.com/v1beta').replace(/\/$/, '');
const ADMIN_PIN = process.env.ADMIN_PIN || '';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const MAX_AUDIO_MB = parseInt(process.env.MAX_AUDIO_MB || '15', 10);
const MAX_BODY = Math.max(Math.ceil(MAX_AUDIO_MB * 1.4), 4) * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = parseInt(process.env.UPSTREAM_TIMEOUT_MS || '180000', 10);
const CORS_ORIGINS = (process.env.CORS_ORIGINS || '*').split(',').map(s => s.trim()).filter(Boolean);
const SESSION_DAYS = 30;

const AUDIO_MIMES = new Set(['audio/mpeg','audio/mp3','audio/wav','audio/x-wav','audio/wave','audio/ogg','audio/opus','audio/mp4','audio/m4a','audio/x-m4a','audio/aac','audio/flac','audio/webm','audio/amr','audio/3gpp']);
const LANGUAGES = { auto:'the spoken language (detect it yourself)', ur:'Urdu (اردو)', ar:'Arabic (العربية)', en:'English', hi:'Hindi (हिन्दी)', fa:'Persian (فارسی)', ps:'Pashto (پښتو)' };
const MSG = {
  noKey:'The SAUT transcription service is not fully connected yet. It will start as soon as the API key is added on the server, in shaa Allah.',
  busy:'The service is busy right now or today’s limit has been reached. Please try again later.',
  limit:'Your transcription limit for today has been reached. Please try again tomorrow, in shaa Allah.',
  badFile:'This audio file was not accepted. Please choose an MP3, WAV, M4A, OGG or WEBM file.',
  tooBig:`This audio file is too large. At most ${MAX_AUDIO_MB} MB can be sent per part; long recordings are split automatically, so please select the file again and retry.`,
  noConsent:'Please tick the consent box first, confirming that the audio will be processed by Google Gemini.',
  empty:'No audio was received. Please choose a file or record first.',
  noSpeech:'No clear speech was found in this audio, so no transcript could be created. Please try a clearer recording.',
  bad:'The request was not valid. Please try again.',
  noText:'A transcript is needed first.',
  maintenance:'The service is under maintenance for a short time. Please try again later, in shaa Allah.',
};

/* ---------- database (JSON file, atomic writes) ---------- */
const DB_FILE = path.join(DATA_DIR, 'db.json');
let db = { users:[], sessions:{}, transcripts:[], audit:[],
  settings:{ announcement:'', dailyPerIp:parseInt(process.env.DAILY_LIMIT_PER_IP||'30',10),
    dailyGlobal:parseInt(process.env.DAILY_LIMIT_GLOBAL||'200',10), maintenance:false,
    freeNote:'SAUT AI Tool is currently offered as a free service (khidmat) by MEEM Online Academy, within daily fair-use limits.' },
  stats:{ transcriptions:0, process:0, failures:0, byDay:{} } };
try { fs.mkdirSync(DATA_DIR,{recursive:true});
  if (fs.existsSync(DB_FILE)) { const j=JSON.parse(fs.readFileSync(DB_FILE,'utf8')); db={...db,...j,settings:{...db.settings,...(j.settings||{})},stats:{...db.stats,...(j.stats||{})}}; }
} catch(e){ console.error('db load', e.message); }
let saveTimer=null;
function saveDb(){ clearTimeout(saveTimer); saveTimer=setTimeout(()=>{ try{
  const tmp=DB_FILE+'.tmp'; fs.writeFileSync(tmp,JSON.stringify(db)); fs.renameSync(tmp,DB_FILE);
}catch(e){ console.error('db save',e.message);} },150); }
function audit(action,detail){ db.audit.unshift({at:new Date().toISOString(),action,detail:String(detail||'').slice(0,200)}); db.audit=db.audit.slice(0,300); saveDb(); }

/* ---------- auth helpers ---------- */
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
function hashPassword(pw){ const salt=crypto.randomBytes(16).toString('hex');
  return salt+':'+crypto.scryptSync(pw,salt,64).toString('hex'); }
function verifyPassword(pw,stored){ try{ const [salt,hash]=stored.split(':');
  return crypto.timingSafeEqual(Buffer.from(hash,'hex'),crypto.scryptSync(pw,salt,64)); }catch{ return false; } }
function newSession(userId,role){ const token=crypto.randomBytes(32).toString('hex');
  db.sessions[sha(token)]={userId,role,expires:Date.now()+SESSION_DAYS*864e5}; saveDb(); return token; }
function authOf(req){ const h=req.headers.authorization||'';
  const token=h.startsWith('Bearer ')?h.slice(7):''; if(!token) return null;
  const s=db.sessions[sha(token)]; if(!s||s.expires<Date.now()) return null;
  if(s.role==='admin') return {role:'admin',user:null};
  const user=db.users.find(u=>u.id===s.userId);
  return user?{role:'user',user}:null; }
const publicUser=u=>({id:u.id,name:u.name,email:u.email,createdAt:u.createdAt,usage:u.usage||0,disabled:!!u.disabled});

/* ---------- limits / stats ---------- */
let counterDay=''; const perIp=new Map(); let globalCount=0;
function checkLimit(ip){ const today=new Date().toISOString().slice(0,10);
  if(today!==counterDay){counterDay=today;perIp.clear();globalCount=0;}
  if(globalCount>=db.settings.dailyGlobal) return false;
  if((perIp.get(ip)||0)>=db.settings.dailyPerIp) return false;
  perIp.set(ip,(perIp.get(ip)||0)+1); globalCount++; return true; }
function bumpStat(kind){ db.stats[kind]=(db.stats[kind]||0)+1;
  const d=new Date().toISOString().slice(0,10);
  db.stats.byDay[d]=(db.stats.byDay[d]||0)+1; saveDb(); }

/* ---------- http helpers ---------- */
function corsOrigin(req){ const o=req.headers.origin||'';
  if(CORS_ORIGINS.includes('*')) return '*';
  return CORS_ORIGINS.includes(o)?o:CORS_ORIGINS[0]; }
function send(req,res,status,obj){ res.writeHead(status,{
  'Content-Type':'application/json; charset=utf-8',
  'Access-Control-Allow-Origin':corsOrigin(req),
  'Access-Control-Allow-Methods':'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers':'Content-Type, Authorization',
  'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store'});
  res.end(JSON.stringify(obj)); }
function readBody(req,res,cb){ let size=0; const chunks=[]; let done=false;
  req.on('data',c=>{ size+=c.length;
    if(size>MAX_BODY&&!done){done=true;send(req,res,200,{ok:false,message:MSG.tooBig});req.destroy();}
    else if(!done) chunks.push(c); });
  req.on('end',()=>{ if(!done){ let body={}; try{body=JSON.parse(Buffer.concat(chunks).toString('utf8')||'{}');}catch{return send(req,res,200,{ok:false,message:MSG.bad});} cb(body);} });
  req.on('error',()=>{ if(!done){done=true;send(req,res,200,{ok:false,message:MSG.bad});} }); }
const ipOf=req=>(req.headers['x-forwarded-for']||req.socket.remoteAddress||'unknown').split(',')[0].trim();

/* ---------- Gemini ---------- */
function transcribePrompt(language,timestamps,speakers){
  const lang=LANGUAGES[language]||LANGUAGES.auto;
  return `Transcribe this audio exactly as spoken, in ${lang}.
Rules:
- Write only what is actually spoken. Never invent, summarize, translate or add words.
- Use correct script for the language (Urdu/Arabic/Persian/Pashto in Arabic script, Hindi in Devanagari, English in Latin).
- Add natural punctuation and paragraph breaks.
- If a short part is unclear, write [unclear] and continue.
- Names, numbers and religious terms: write them as heard; do not guess a different word.
${speakers?'- Identify different speakers as Speaker 1, Speaker 2, ... in the speaker field. If only one speaker, use "Speaker 1".':'- Do not label speakers; leave speaker empty.'}
${timestamps?'- Give start and end time of each segment in seconds (numbers, e.g. 12.5).':'- Set start and end to null.'}
Return ONLY valid JSON, no markdown, in exactly this shape:
{"language":"<detected language code: ur|ar|en|hi|fa|ps|other>","text":"<full transcript>","segments":[{"start":<seconds or null>,"end":<seconds or null>,"speaker":"<label or empty>","text":"<segment text>"}]}
If there is no intelligible speech at all, return {"language":"","text":"","segments":[]}.`; }
async function callGemini(parts,maxTokens){
  const ctrl=new AbortController(); const timer=setTimeout(()=>ctrl.abort(),UPSTREAM_TIMEOUT_MS);
  try{ const r=await fetch(`${API_BASE}/models/${MODEL}:generateContent`,{method:'POST',signal:ctrl.signal,
      headers:{'Content-Type':'application/json','x-goog-api-key':API_KEY},
      body:JSON.stringify({contents:[{role:'user',parts}],generationConfig:{temperature:0.1,maxOutputTokens:maxTokens||8192}})});
    if(r.status===429) return {error:MSG.busy};
    if(!r.ok){ console.error('gemini status',r.status); return {error:MSG.busy}; }
    const j=await r.json();
    const text=j?.candidates?.[0]?.content?.parts?.map(p=>p.text||'').join('').trim();
    if(!text) return {error:MSG.noSpeech};
    return {text};
  }catch(e){ console.error('gemini error',e.name||'error'); return {error:MSG.busy}; }
  finally{ clearTimeout(timer); } }
function parseTranscript(raw){
  let s=String(raw).replace(/^```(?:json)?/i,'').replace(/```$/,'').trim();
  const a=s.indexOf('{'),b=s.lastIndexOf('}');
  if(a>=0&&b>a){ try{ const j=JSON.parse(s.slice(a,b+1));
    const segments=Array.isArray(j.segments)?j.segments.filter(x=>x&&typeof x.text==='string'&&x.text.trim())
      .map(x=>({start:typeof x.start==='number'?x.start:null,end:typeof x.end==='number'?x.end:null,
        speaker:typeof x.speaker==='string'?x.speaker.slice(0,40):'',text:x.text.trim()})):[];
    const text=(typeof j.text==='string'&&j.text.trim())?j.text.trim():segments.map(x=>x.text).join('\n');
    return {language:typeof j.language==='string'?j.language.slice(0,10):'',text,segments};
  }catch{} }
  return {language:'',text:s,segments:[]}; }

/* ---------- routes ---------- */
const server=http.createServer((req,res)=>{
  const url=new URL(req.url,'http://localhost'); const p=url.pathname;
  if(req.method==='OPTIONS') return send(req,res,204,{});
  const auth=authOf(req);

  if(req.method==='GET'&&(p==='/'||p==='/health')) return send(req,res,200,{
    ok:true,service:'saut-ai',model:MODEL,keyConfigured:Boolean(API_KEY),
    adminConfigured:Boolean(ADMIN_PIN),maintenance:db.settings.maintenance,
    announcement:db.settings.announcement,freeNote:db.settings.freeNote,
    limits:{maxAudioMB:MAX_AUDIO_MB,dailyPerIp:db.settings.dailyPerIp,dailyGlobal:db.settings.dailyGlobal},
    formats:['MP3','WAV','M4A','AAC','OGG','FLAC','AMR','MP4','WEBM','MOV'],
    languages:Object.keys(LANGUAGES)});

  /* auth */
  if(req.method==='POST'&&p==='/auth/register') return readBody(req,res,body=>{
    const name=String(body.name||'').trim().slice(0,80);
    const email=String(body.email||'').trim().toLowerCase().slice(0,160);
    const pw=String(body.password||'');
    if(!name||!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return send(req,res,200,{ok:false,message:'Please enter your name and a valid email address.'});
    if(pw.length<8) return send(req,res,200,{ok:false,message:'Password must be at least 8 characters.'});
    if(db.users.some(u=>u.email===email)) return send(req,res,200,{ok:false,message:'An account with this email already exists. Please log in.'});
    const user={id:'u'+Date.now().toString(36)+crypto.randomBytes(3).toString('hex'),
      name,email,passHash:hashPassword(pw),createdAt:new Date().toISOString(),usage:0,disabled:false};
    db.users.push(user); audit('register',email);
    return send(req,res,200,{ok:true,token:newSession(user.id,'user'),user:publicUser(user)}); });
  if(req.method==='POST'&&p==='/auth/login') return readBody(req,res,body=>{
    const email=String(body.email||'').trim().toLowerCase();
    const user=db.users.find(u=>u.email===email);
    if(!user||!verifyPassword(String(body.password||''),user.passHash))
      return send(req,res,200,{ok:false,message:'Email or password is incorrect.'});
    if(user.disabled) return send(req,res,200,{ok:false,message:'This account has been disabled. Please contact MEEM Online Academy.'});
    return send(req,res,200,{ok:true,token:newSession(user.id,'user'),user:publicUser(user)}); });
  if(req.method==='GET'&&p==='/auth/me'){
    if(!auth||auth.role!=='user') return send(req,res,200,{ok:false,message:'Not signed in.'});
    return send(req,res,200,{ok:true,user:publicUser(auth.user)}); }
  if(req.method==='POST'&&p==='/auth/logout') return readBody(req,res,()=>{
    const h=req.headers.authorization||''; if(h.startsWith('Bearer ')) delete db.sessions[sha(h.slice(7))];
    saveDb(); return send(req,res,200,{ok:true}); });
  if(req.method==='POST'&&p==='/auth/change-password') return readBody(req,res,body=>{
    if(!auth||auth.role!=='user') return send(req,res,200,{ok:false,message:'Please log in first.'});
    if(!verifyPassword(String(body.currentPassword||''),auth.user.passHash))
      return send(req,res,200,{ok:false,message:'Current password is incorrect.'});
    const pw=String(body.newPassword||'');
    if(pw.length<8) return send(req,res,200,{ok:false,message:'New password must be at least 8 characters.'});
    auth.user.passHash=hashPassword(pw); saveDb(); audit('change-password',auth.user.email);
    return send(req,res,200,{ok:true,message:'Password changed.'}); });
  if(req.method==='POST'&&p==='/auth/delete-account') return readBody(req,res,body=>{
    if(!auth||auth.role!=='user') return send(req,res,200,{ok:false,message:'Please log in first.'});
    if(!verifyPassword(String(body.password||''),auth.user.passHash))
      return send(req,res,200,{ok:false,message:'Password is incorrect.'});
    db.transcripts=db.transcripts.filter(t=>t.userId!==auth.user.id);
    db.users=db.users.filter(u=>u.id!==auth.user.id);
    for(const k of Object.keys(db.sessions)) if(db.sessions[k].userId===auth.user.id) delete db.sessions[k];
    audit('delete-account',auth.user.email); saveDb();
    return send(req,res,200,{ok:true,message:'Your account and saved transcripts have been deleted.'}); });

  /* synced transcripts (signed-in users) */
  if(p==='/transcripts'&&req.method==='GET'){
    if(!auth||auth.role!=='user') return send(req,res,200,{ok:false,message:'Please log in first.'});
    return send(req,res,200,{ok:true,transcripts:db.transcripts.filter(t=>t.userId===auth.user.id)
      .sort((a,b)=>b.createdAt.localeCompare(a.createdAt)).slice(0,200)}); }
  if(p==='/transcripts'&&req.method==='POST') return readBody(req,res,body=>{
    if(!auth||auth.role!=='user') return send(req,res,200,{ok:false,message:'Please log in first.'});
    const text=String(body.text||'').slice(0,400000);
    if(!text.trim()) return send(req,res,200,{ok:false,message:MSG.noText});
    const id=String(body.id||'d'+Date.now()).slice(0,60);
    const doc={id,userId:auth.user.id,title:String(body.title||'Transcript').slice(0,200),
      text,segments:Array.isArray(body.segments)?body.segments.slice(0,2000):[],
      language:String(body.language||'').slice(0,10),sourceName:String(body.sourceName||'').slice(0,200),
      duration:typeof body.duration==='number'?body.duration:null,
      status:'completed',createdAt:String(body.createdAt||new Date().toISOString()),
      updatedAt:new Date().toISOString()};
    db.transcripts=db.transcripts.filter(t=>!(t.id===id&&t.userId===auth.user.id));
    db.transcripts.push(doc); saveDb();
    return send(req,res,200,{ok:true,id}); });
  if(p.startsWith('/transcripts/')&&req.method==='DELETE'){
    if(!auth||auth.role!=='user') return send(req,res,200,{ok:false,message:'Please log in first.'});
    const id=decodeURIComponent(p.slice('/transcripts/'.length));
    db.transcripts=db.transcripts.filter(t=>!(t.id===id&&t.userId===auth.user.id)); saveDb();
    return send(req,res,200,{ok:true}); }

  /* admin */
  if(req.method==='POST'&&p==='/admin/login') return readBody(req,res,body=>{
    if(!ADMIN_PIN) return send(req,res,200,{ok:false,message:'Admin PIN is not set on the server yet (ADMIN_PIN).'});
    const pin=String(body.pin||'');
    const okPin=pin.length===ADMIN_PIN.length&&crypto.timingSafeEqual(Buffer.from(pin),Buffer.from(ADMIN_PIN));
    if(!okPin){ audit('admin-login-failed',ipOf(req)); return send(req,res,200,{ok:false,message:'Incorrect PIN.'}); }
    audit('admin-login',ipOf(req));
    return send(req,res,200,{ok:true,token:newSession('admin','admin')}); });
  if(p.startsWith('/admin/')){
    if(!auth||auth.role!=='admin') return send(req,res,200,{ok:false,message:'Admin sign-in required.'});
    if(req.method==='GET'&&p==='/admin/stats') return send(req,res,200,{ok:true,
      users:db.users.length,transcripts:db.transcripts.length,stats:db.stats,
      settings:db.settings,keyConfigured:Boolean(API_KEY),model:MODEL,
      todayUsed:globalCount,audit:db.audit.slice(0,50)});
    if(req.method==='GET'&&p==='/admin/users') return send(req,res,200,{ok:true,
      users:db.users.map(u=>({...publicUser(u),
        transcripts:db.transcripts.filter(t=>t.userId===u.id).length}))});
    if(req.method==='POST'&&p==='/admin/user-action') return readBody(req,res,body=>{
      const u=db.users.find(x=>x.id===body.userId);
      if(!u) return send(req,res,200,{ok:false,message:'User not found.'});
      if(body.action==='disable') u.disabled=true;
      else if(body.action==='enable') u.disabled=false;
      else if(body.action==='delete'){ db.transcripts=db.transcripts.filter(t=>t.userId!==u.id);
        db.users=db.users.filter(x=>x.id!==u.id); }
      else return send(req,res,200,{ok:false,message:MSG.bad});
      audit('admin-user-'+body.action,u.email); saveDb();
      return send(req,res,200,{ok:true}); });
    if(req.method==='POST'&&p==='/admin/settings') return readBody(req,res,body=>{
      if(typeof body.announcement==='string') db.settings.announcement=body.announcement.slice(0,300);
      if(typeof body.freeNote==='string') db.settings.freeNote=body.freeNote.slice(0,400);
      if(Number.isFinite(body.dailyPerIp)) db.settings.dailyPerIp=Math.max(1,Math.min(10000,body.dailyPerIp|0));
      if(Number.isFinite(body.dailyGlobal)) db.settings.dailyGlobal=Math.max(1,Math.min(100000,body.dailyGlobal|0));
      if(typeof body.maintenance==='boolean') db.settings.maintenance=body.maintenance;
      audit('admin-settings',''); saveDb();
      return send(req,res,200,{ok:true,settings:db.settings}); });
    return send(req,res,404,{ok:false,message:MSG.bad}); }

  /* transcription */
  if(req.method==='POST'&&p==='/transcribe') return readBody(req,res,async body=>{
    if(db.settings.maintenance&&auth?.role!=='admin') return send(req,res,200,{ok:false,message:MSG.maintenance});
    if(auth?.user?.disabled) return send(req,res,200,{ok:false,message:'This account has been disabled.'});
    if(body.consent!==true) return send(req,res,200,{ok:false,message:MSG.noConsent});
    const mime=String(body.mimeType||'').toLowerCase().split(';')[0].trim();
    if(!AUDIO_MIMES.has(mime)) return send(req,res,200,{ok:false,message:MSG.badFile});
    const audio=String(body.audioBase64||'');
    if(!audio) return send(req,res,200,{ok:false,message:MSG.empty});
    if(audio.length>MAX_AUDIO_MB*1024*1024*1.37) return send(req,res,200,{ok:false,message:MSG.tooBig});
    if(!/^[A-Za-z0-9+/=\s]+$/.test(audio.slice(0,4096))) return send(req,res,200,{ok:false,message:MSG.badFile});
    if(!API_KEY) return send(req,res,200,{ok:false,message:MSG.noKey});
    if(!checkLimit(ipOf(req))) return send(req,res,200,{ok:false,message:MSG.limit});
    const language=LANGUAGES[body.language]?body.language:'auto';
    const out=await callGemini([{text:transcribePrompt(language,body.timestamps===true,body.speakers===true)},
      {inline_data:{mime_type:mime==='audio/mp3'?'audio/mpeg':mime,data:audio}}],16384);
    if(out.error){ bumpStat('failures'); return send(req,res,200,{ok:false,message:out.error}); }
    const t=parseTranscript(out.text);
    if(!t.text){ bumpStat('failures'); return send(req,res,200,{ok:false,message:MSG.noSpeech}); }
    bumpStat('transcriptions');
    if(auth?.user){ auth.user.usage=(auth.user.usage||0)+1; saveDb(); }
    return send(req,res,200,{ok:true,language:t.language||(language==='auto'?'':language),text:t.text,segments:t.segments}); });
  if(req.method==='POST'&&p==='/process') return readBody(req,res,async body=>{
    if(db.settings.maintenance&&auth?.role!=='admin') return send(req,res,200,{ok:false,message:MSG.maintenance});
    const text=String(body.text||'').slice(0,60000).trim();
    if(!text) return send(req,res,200,{ok:false,message:MSG.noText});
    if(!API_KEY) return send(req,res,200,{ok:false,message:MSG.noKey});
    if(!checkLimit(ipOf(req))) return send(req,res,200,{ok:false,message:MSG.limit});
    const target=LANGUAGES[body.targetLanguage]&&body.targetLanguage!=='auto'?LANGUAGES[body.targetLanguage]:'Urdu (اردو)';
    const prompt=body.type==='translate'
      ?`Translate the following transcript into ${target}. Keep paragraph breaks. Do not add explanations. If a religious term has no exact equivalent, keep the term and give a short meaning in brackets.\n\n${text}`
      :`Summarize the following transcript in the same language as the transcript. Give: 1) a short summary paragraph, 2) main points as a list. Do not add anything that is not in the transcript. Never invent references.\n\n${text}`;
    const out=await callGemini([{text:prompt}],4096);
    if(out.error){ bumpStat('failures'); return send(req,res,200,{ok:false,message:out.error}); }
    bumpStat('process');
    return send(req,res,200,{ok:true,text:out.text}); });

  return send(req,res,404,{ok:false,message:MSG.bad});
});
if(require.main===module) server.listen(PORT,()=>console.log(`saut-ai listening on ${PORT}, model ${MODEL}, key ${API_KEY?'set':'NOT set'}, admin ${ADMIN_PIN?'set':'NOT set'}`));
module.exports={server,parseTranscript};
