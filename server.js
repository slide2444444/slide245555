'use strict';
// SLIDE 24 backend v1 — Node 22+, ไม่ต้องติดตั้งแพ็กเกจเพิ่ม (http + node:sqlite + crypto)
// สรุปวิธีเข้าระบบของแต่ละบทบาท:
//   ลูกค้า   -> ไม่ต้องสมัคร ใช้แค่เบอร์โทร + OTP (ไม่มีรหัสผ่าน)
//   รถร่วม   -> สมัครด้วยอีเมล+รหัสผ่าน ส่งเอกสาร รออนุมัติจากแอดมิน
//   แอดมิน   -> ขอสิทธิ์ด้วยอีเมล+รหัสผ่าน รอแอดมินท่านอื่นอนุมัติ แล้วเข้าสู่ระบบด้วยอีเมล+รหัสผ่าน
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {DatabaseSync}=require('node:sqlite');
const PORT=+process.env.PORT||3000,PROD=process.env.NODE_ENV==='production';
const SECRET=process.env.APP_SECRET||(PROD?(()=>{throw new Error('ต้องตั้ง APP_SECRET')})():'dev-secret-change-me');
if(PROD&&!process.env.ID_KEY)throw new Error('ต้องตั้ง ID_KEY สำหรับ production');
const KEY=crypto.createHash('sha256').update(process.env.ID_KEY||SECRET+':nid').digest();
const dbPath=process.env.DB_FILE||path.join(__dirname,'slide24.db');fs.mkdirSync(path.dirname(dbPath),{recursive:true});const db=new DatabaseSync(dbPath);
db.exec(`PRAGMA journal_mode=WAL;PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,pw TEXT NOT NULL,role TEXT NOT NULL,created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS partners(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),name TEXT,province TEXT,truck TEXT,capacity TEXT,length TEXT,plate TEXT,plate_norm TEXT UNIQUE,nid_enc TEXT,nid_hash TEXT UNIQUE,nid_masked TEXT,status TEXT DEFAULT 'pending',verified INTEGER DEFAULT 0,created TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at TEXT,actor TEXT,action TEXT,target TEXT);
CREATE TABLE IF NOT EXISTS otp(id INTEGER PRIMARY KEY,phone TEXT NOT NULL,code_hash TEXT NOT NULL,expires TEXT NOT NULL,attempts INTEGER DEFAULT 0,created TEXT NOT NULL);`);
const now=()=>new Date().toISOString(),q=(s,...a)=>db.prepare(s).all(...a),one=(s,...a)=>db.prepare(s).get(...a),run=(s,...a)=>db.prepare(s).run(...a);
// migration: เพิ่มคอลัมน์ใหม่ให้ตารางเดิมแบบปลอดภัย (ไม่กระทบฐานข้อมูลที่มีอยู่แล้ว)
const ensureCol=(table,col,decl)=>{if(!q(`PRAGMA table_info(${table})`).some(c=>c.name===col))db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${decl}`)};
ensureCol('users','admin_status','TEXT'); // NULL=ไม่เกี่ยวข้อง(ไม่ใช่แอดมิน), 'pending'/'approved'/'rejected' สำหรับ role=admin
ensureCol('users','phone','TEXT');        // สำหรับ role=customer (ไม่ใช้อีเมล/รหัสผ่าน)
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone ON users(phone) WHERE phone IS NOT NULL');
const audit=(actor,action,target)=>run('INSERT INTO audit(at,actor,action,target) VALUES(?,?,?,?)',now(),actor,action,String(target||''));
const hashPw=p=>{const s=crypto.randomBytes(16);return s.toString('hex')+':'+crypto.scryptSync(p,s,64).toString('hex')};
const checkPw=(p,h)=>{const [s,k]=h.split(':');return crypto.timingSafeEqual(crypto.scryptSync(p,Buffer.from(s,'hex'),64),Buffer.from(k,'hex'))};
const enc=t=>{const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',KEY,iv),d=Buffer.concat([c.update(t,'utf8'),c.final()]);return [iv,c.getAuthTag(),d].map(b=>b.toString('hex')).join(':')};
const dec=t=>{const [iv,tag,d]=t.split(':').map(h=>Buffer.from(h,'hex')),c=crypto.createDecipheriv('aes-256-gcm',KEY,iv);c.setAuthTag(tag);return Buffer.concat([c.update(d),c.final()]).toString('utf8')};
const hmac=t=>crypto.createHmac('sha256',SECRET).update(t).digest('hex');
const sign=o=>{const b=Buffer.from(JSON.stringify(o)).toString('base64url');return b+'.'+hmac(b)};
const verify=t=>{try{const [b,s]=String(t).split('.');if(!crypto.timingSafeEqual(Buffer.from(hmac(b)),Buffer.from(s||'')))return null;const o=JSON.parse(Buffer.from(b,'base64url'));return o.exp>Date.now()?o:null}catch{return null}};
const nidOk=n=>/^\d{13}$/.test(n)&&((11-[...n].slice(0,12).reduce((s,d,i)=>s+d*(13-i),0)%11)%10)===+n[12];
const plateOk=p=>/^[0-9ก-ฮ\- ]{3,12}$/.test(p)&&/\d/.test(p);
const phoneOk=p=>/^0\d{9}$/.test(p);
const hits=new Map();setInterval(()=>{const t=Date.now();for(const [ip,a] of hits){const recent=a.filter(x=>t-x<9e5);if(recent.length)hits.set(ip,recent);else hits.delete(ip)}},900000).unref();const limited=(ip)=>{const t=Date.now(),a=(hits.get(ip)||[]).filter(x=>t-x<9e5);a.push(t);hits.set(ip,a);return a.length>20};

// ---------- SMS OTP (ใช้ fetch ในตัว Node ยิงไปผู้ให้บริการ SMS ของคุณเอง — ตั้งค่า SMS_API_URL/SMS_API_KEY) ----------
// ThaiBulkSMS OTP: provider generates, sends, and verifies the PIN.
const TBS_KEY=process.env.THAIBULKSMS_OTP_KEY;
const TBS_SECRET=process.env.THAIBULKSMS_OTP_SECRET;
if(Boolean(TBS_KEY)!==Boolean(TBS_SECRET)) throw new Error('Set both THAIBULKSMS_OTP_KEY and THAIBULKSMS_OTP_SECRET');
const TBS_ENABLED=Boolean(TBS_KEY&&TBS_SECRET);
if(PROD&&!TBS_ENABLED) throw new Error('Production requires THAIBULKSMS_OTP_KEY and THAIBULKSMS_OTP_SECRET');
async function tbsOtp(endpoint, fields){
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),10000);
 try{
  const response=await fetch('https://otp.thaibulksms.com/v2/otp/'+endpoint,{
   method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','Accept':'application/json'},
   body:new URLSearchParams({key:cvys6P3ZFPAUL0QGFeQ7UwbIEyI1uV,secret:1omathMLmJHuE_clUjti7q_LzJ8pQ_,...fields}),signal:controller.signal
  });
  const data=await response.json().catch(()=>({}));
  if(!response.ok||data.status!=='success'){
   console.error('ThaiBulkSMS OTP failed:',endpoint,'HTTP',response.status,'code:',data.code||'unknown');
   throw new HttpErr(502,endpoint==='request'?'ส่ง OTP ไม่สำเร็จ กรุณาตรวจสอบเครดิตหรือการตั้งค่า SMS':'ยืนยัน OTP ไม่สำเร็จ กรุณาตรวจสอบรหัสอีกครั้ง');
  }
  return data;
 }catch(e){if(e instanceof HttpErr)throw e;console.error('ThaiBulkSMS OTP network error:',e.name);throw new HttpErr(502,'เชื่อมต่อบริการ OTP ไม่สำเร็จ กรุณาลองใหม่');}
 finally{clearTimeout(timer)}
}
const SMS_API_URL=process.env.SMS_API_URL,SMS_API_KEY=process.env.SMS_API_KEY;
const sendSms=async(phone,text)=>{
 if(!SMS_API_URL){if(PROD)throw new HttpErr(503,'ระบบ SMS ยังไม่พร้อมใช้งาน');console.log(`\n[DEV SMS] ยังไม่ได้ตั้งค่า SMS_API_URL จึงพิมพ์แทนการส่งจริง —\nถึงเบอร์: ${phone}\n${text}\n`);return {dev:true}}
 try{const r=await fetch(SMS_API_URL,{method:'POST',headers:{'Content-Type':'application/json',...(SMS_API_KEY?{Authorization:'Bearer '+SMS_API_KEY}:{})},body:JSON.stringify({to:phone,message:text})});
  if(!r.ok)throw new Error('SMS provider HTTP '+r.status);return {dev:false}}
 catch(e){console.error('ส่ง SMS ผิดพลาด:',e.message);throw new HttpErr(503,'ส่ง SMS ไม่สำเร็จ กรุณาลองใหม่')}
};

if(!one("SELECT id FROM users WHERE role='admin'")){const pw=process.env.ADMIN_PASSWORD||crypto.randomBytes(9).toString('base64url'),em=process.env.ADMIN_EMAIL||'admin@slide24.local';
 run('INSERT INTO users(email,pw,role,created,admin_status) VALUES(?,?,?,?,?)',em,hashPw(pw),'admin',now(),'approved');console.log(`สร้างแอดมินแรก: ${em} / ${pw}  (จดไว้ แล้วเปลี่ยนภายหลัง)`)}
class HttpErr extends Error{constructor(c,m){super(m);this.code=c}}
const body=req=>new Promise((ok,no)=>{let s='';req.on('data',c=>{s+=c;if(s.length>2e4){no(new HttpErr(413,'ข้อมูลใหญ่เกินไป'));req.destroy()}});req.on('end',()=>{try{ok(s?JSON.parse(s):{})}catch{no(new HttpErr(400,'รูปแบบข้อมูลไม่ถูกต้อง'))}})});
const auth=(req,role)=>{const u=verify((req.headers.authorization||'').replace(/^Bearer /,''));if(!u)throw new HttpErr(401,'กรุณาเข้าสู่ระบบ');if(role&&u.role!==role)throw new HttpErr(403,'ไม่มีสิทธิ์');const live=one('SELECT role,admin_status FROM users WHERE id=?',u.uid);if(!live||live.role!==u.role||(live.role==='admin'&&live.admin_status!=='approved'))throw new HttpErr(403,'บัญชีนี้ไม่มีสิทธิ์ใช้งาน');return u};
const pub=p=>({id:p.id,name:p.name,province:p.province,truck:p.truck,capacity:p.capacity,length:p.length,plate:p.plate,nid_masked:p.nid_masked,status:p.status,verified:!!p.verified,created:p.created});
const pubAdmin=a=>({id:a.id,email:a.email,admin_status:a.admin_status||'approved',created:a.created});
const emailOk=e=>/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e);
const routes={
 'POST /api/partners/register':async(req,ip)=>{if(limited(ip))throw new HttpErr(429,'ลองใหม่ภายหลัง');const v=await body(req);const s=k=>String(v[k]??'').trim();
  const nid=s('nid').replace(/\D/g,''),plate=s('plate').replace(/\s+/g,' '),email=s('email').toLowerCase();
  if(!emailOk(email))throw new HttpErr(400,'อีเมลไม่ถูกต้อง');
  if(s('password').length<8)throw new HttpErr(400,'รหัสผ่านต้องมีอย่างน้อย 8 ตัว');
  if(!s('name')||!s('province')||!s('truck'))throw new HttpErr(400,'กรอกข้อมูลให้ครบ');
  if(!plateOk(plate))throw new HttpErr(400,'ทะเบียนรถไม่ถูกต้อง');if(!nidOk(nid))throw new HttpErr(400,'เลขบัตรประชาชนไม่ถูกต้อง');if(!v.consent)throw new HttpErr(400,'ต้องยินยอมการเก็บข้อมูล');
  try{db.exec('BEGIN');const u=run('INSERT INTO users(email,pw,role,created) VALUES(?,?,?,?)',email,hashPw(s('password')),'partner',now());
   const r=run('INSERT INTO partners(user_id,name,province,truck,capacity,length,plate,plate_norm,nid_enc,nid_hash,nid_masked,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',u.lastInsertRowid,s('name'),s('province'),s('truck'),s('capacity'),s('length'),plate,plate.replace(/[\s-]/g,''),enc(nid),hmac('nid:'+nid),`${nid[0]}-${nid.slice(1,5)}-xxxxx-xx-${nid[12]}`,now());
   audit('system','partner_register',r.lastInsertRowid);db.exec('COMMIT');return {status:201,body:{ok:true,id:Number(r.lastInsertRowid)}}}
  catch(e){try{db.exec('ROLLBACK')}catch{}if(/UNIQUE/.test(e.message))throw new HttpErr(409,'อีเมล ทะเบียน หรือเลขบัตรนี้มีในระบบแล้ว');throw e}},
 // สมัครเป็นแอดมินใหม่ — บันทึกไว้สถานะ "รออนุมัติ" ต้องให้แอดมินที่อนุมัติแล้วกดอนุมัติก่อนถึงจะเข้าสู่ระบบได้
 'POST /api/admin/register':async(req,ip)=>{if(limited(ip))throw new HttpErr(429,'ลองใหม่ภายหลัง');const v=await body(req);const s=k=>String(v[k]??'').trim();
  const email=s('email').toLowerCase();
  if(!emailOk(email))throw new HttpErr(400,'อีเมลไม่ถูกต้อง');
  if(s('password').length<8)throw new HttpErr(400,'รหัสผ่านต้องมีอย่างน้อย 8 ตัว');
  if(!s('name'))throw new HttpErr(400,'กรอกชื่อให้ครบ');
  if(!v.consent)throw new HttpErr(400,'ต้องยินยอมเงื่อนไขการขอสิทธิ์แอดมิน');
  try{const r=run('INSERT INTO users(email,pw,role,created,admin_status) VALUES(?,?,?,?,?)',email,hashPw(s('password')),'admin',now(),'pending');
   audit('system','admin_register',r.lastInsertRowid);
   return {status:201,body:{ok:true,message:'ส่งคำขอสิทธิ์แอดมินแล้ว กรุณารอผู้ดูแลระบบอนุมัติ'}}}
  catch(e){if(/UNIQUE/.test(e.message))throw new HttpErr(409,'อีเมลนี้มีในระบบแล้ว');throw e}},
 // ลูกค้า: ไม่มีการ "สมัคร" แยก — ขอ OTP ด้วยเบอร์โทร แล้วยืนยันรหัสเพื่อเข้าระบบได้เลย (จะสร้างบัญชีให้อัตโนมัติถ้ายังไม่มี)
 'POST /api/customers/otp/request':async(req,ip)=>{if(limited(ip))throw new HttpErr(429,'ลองใหม่ภายหลัง');const v=await body(req);
  const phone=String(v.phone||'').replace(/\D/g,'');
  if(!phoneOk(phone))throw new HttpErr(400,'เบอร์โทรศัพท์ไม่ถูกต้อง (ต้องเป็นเลข 10 หลัก ขึ้นต้นด้วย 0)');
  // Do not store the provider secret or the OTP PIN in the database.
  const expires=new Date(Date.now()+5*60000).toISOString();
  let stored;
  if(TBS_ENABLED){
   const result=await tbsOtp('request',{msisdn:phone});
   if(!result.token||typeof result.token!=='string')throw new HttpErr(502,'ผู้ให้บริการไม่ส่ง Token กลับมา');
   stored='tbs:'+result.token;
  }else{
   const code=String(crypto.randomInt(0,1000000)).padStart(6,'0');
   stored=hmac('otp:'+phone+':'+code);
   console.log('[DEV OTP] phone:',phone,'code:',code);
  }
  run('DELETE FROM otp WHERE phone=?',phone);
  run('INSERT INTO otp(phone,code_hash,expires,attempts,created) VALUES(?,?,?,0,?)',phone,stored,expires,now());
  audit('system','otp_request',phone);
  return {status:201,body:{ok:true,message:'ส่งรหัส OTP ไปที่เบอร์โทรแล้ว'}}},
 'POST /api/customers/otp/verify':async(req,ip)=>{if(limited(ip))throw new HttpErr(429,'ลองใหม่ภายหลัง');const v=await body(req);
  const phone=String(v.phone||'').replace(/\D/g,''),code=String(v.code||'').trim();
  if(!phoneOk(phone))throw new HttpErr(400,'เบอร์โทรศัพท์ไม่ถูกต้อง');
  if(!/^\d{6}$/.test(code))throw new HttpErr(400,'รหัส OTP ต้องเป็นเลข 6 หลัก');
  const row=one('SELECT * FROM otp WHERE phone=? ORDER BY id DESC LIMIT 1',phone);
  if(!row)throw new HttpErr(400,'กรุณาขอรหัส OTP ก่อน');
  if(row.attempts>=5)throw new HttpErr(429,'ลองผิดเกินกำหนด กรุณาขอรหัส OTP ใหม่');
  if(new Date(row.expires)<new Date())throw new HttpErr(400,'รหัส OTP หมดอายุแล้ว กรุณาขอรหัสใหม่');
  if(row.code_hash.startsWith('tbs:')){
   try{await tbsOtp('verify',{token:row.code_hash.slice(4),pin:code})}
   catch(e){run('UPDATE otp SET attempts=attempts+1 WHERE id=?',row.id);throw e}
  }else{
   if(PROD)throw new HttpErr(400,'กรุณาขอ OTP ใหม่');
   if(hmac('otp:'+phone+':'+code)!==row.code_hash){run('UPDATE otp SET attempts=attempts+1 WHERE id=?',row.id);throw new HttpErr(400,'รหัส OTP ไม่ถูกต้อง')}
  }
  run('DELETE FROM otp WHERE phone=?',phone);
  let u=one('SELECT id FROM users WHERE phone=?',phone);
  if(!u){const r=run('INSERT INTO users(email,pw,role,created,phone) VALUES(?,?,?,?,?)',`phone-${phone}@customers.slide24.local`,hashPw(crypto.randomBytes(16).toString('hex')),'customer',now(),phone);u={id:Number(r.lastInsertRowid)};audit('system','customer_create',u.id)}
  else audit('system','customer_login',u.id);
  return {body:{token:sign({uid:u.id,role:'customer',exp:Date.now()+12*36e5}),role:'customer'}}},
 'POST /api/login':async(req,ip)=>{if(limited(ip))throw new HttpErr(429,'ลองใหม่ภายหลัง');const v=await body(req),u=one('SELECT * FROM users WHERE email=?',String(v.email||'').trim().toLowerCase());
  if(!u||!checkPw(String(v.password||''),u.pw))throw new HttpErr(401,'อีเมลหรือรหัสผ่านไม่ถูกต้อง');
  if(u.role==='partner'){const p=one('SELECT status FROM partners WHERE user_id=?',u.id);if(p.status!=='approved')throw new HttpErr(403,p.status==='pending'?'บัญชีรอแอดมินตรวจสอบและอนุมัติ':'ใบสมัครไม่ได้รับการอนุมัติ')}
  if(u.role==='admin'&&u.admin_status&&u.admin_status!=='approved')throw new HttpErr(403,u.admin_status==='pending'?'บัญชีผู้ดูแลระบบรอการอนุมัติจากแอดมินท่านอื่น':'คำขอสิทธิ์แอดมินไม่ได้รับการอนุมัติ');
  return {body:{token:sign({uid:u.id,role:u.role,exp:Date.now()+12*36e5}),role:u.role}}},
 'GET /api/admin/partners':async req=>{auth(req,'admin');return {body:{partners:q('SELECT * FROM partners ORDER BY id DESC').map(pub)}}},
 'GET /api/admin/admins':async req=>{auth(req,'admin');return {body:{admins:q("SELECT id,email,admin_status,created FROM users WHERE role='admin' ORDER BY id DESC").map(pubAdmin)}}},
};
const dyn=async(req,url,ip)=>{let m;
 if(m=url.pathname.match(/^\/api\/admin\/partners\/(\d+)\/(approve|reject)$/)){if(req.method!=='POST')return;const u=auth(req,'admin'),st=m[2]==='approve'?'approved':'rejected';
  if(!run('UPDATE partners SET status=?,verified=? WHERE id=?',st,st==='approved'?1:0,+m[1]).changes)throw new HttpErr(404,'ไม่พบผู้สมัคร');audit('admin:'+u.uid,m[2],m[1]);return {body:{ok:true}}}
 if(m=url.pathname.match(/^\/api\/admin\/partners\/(\d+)\/nid$/)){const u=auth(req,'admin'),p=one('SELECT nid_enc FROM partners WHERE id=?',+m[1]);if(!p)throw new HttpErr(404,'ไม่พบข้อมูล');audit('admin:'+u.uid,'view_nid',m[1]);return {body:{nid:dec(p.nid_enc)}}}
 if(m=url.pathname.match(/^\/api\/admin\/admins\/(\d+)\/(approve|reject)$/)){if(req.method!=='POST')return;const u=auth(req,'admin');
  if(+m[1]===u.uid)throw new HttpErr(400,'ไม่สามารถเปลี่ยนสถานะบัญชีของตัวเองได้');
  const st=m[2]==='approve'?'approved':'rejected';
  if(!run("UPDATE users SET admin_status=? WHERE id=? AND role='admin'",st,+m[1]).changes)throw new HttpErr(404,'ไม่พบบัญชีแอดมิน');
  audit('admin:'+u.uid,'admin_'+m[2],m[1]);return {body:{ok:true}}}};
const PUB=path.resolve(__dirname,'public'),TYPES={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.png':'image/png','.jpg':'image/jpeg','.svg':'image/svg+xml'};
const ALIAS={'/admin/register':'/admin-register.html','/admin/console':'/admin-console.html','/customer/login':'/customer-phone-login.html'};
const ROOT_PAGE='/index.html'; // หน้ารวมลิงก์ไปยังลูกค้า/รถร่วม/แอดมิน
http.createServer(async(req,res)=>{const url=new URL(req.url,'http://x'),ip=req.socket.remoteAddress;
 const send=(c,o,h={})=>{res.writeHead(c,{'Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store',...h});res.end(JSON.stringify(o))};
 try{if(url.pathname.startsWith('/api/')){const r=routes[req.method+' '+url.pathname]?await routes[req.method+' '+url.pathname](req,ip):await dyn(req,url,ip);if(!r)throw new HttpErr(404,'ไม่พบเส้นทาง');return send(r.status||200,r.body)}
  let f=url.pathname==='/'?ROOT_PAGE:ALIAS[url.pathname]||(/^\/(customer|driver|admin)$/.test(url.pathname)?url.pathname+'.html':url.pathname);f=path.resolve(PUB,'.'+f);
  if(!(f===PUB||f.startsWith(PUB+path.sep))||!fs.existsSync(f)||fs.statSync(f).isDirectory()){res.writeHead(404);return res.end('Not found')}
  res.writeHead(200,{'Content-Type':TYPES[path.extname(f)]||'application/octet-stream','X-Content-Type-Options':'nosniff'});fs.createReadStream(f).pipe(res)}
 catch(e){if(!(e instanceof HttpErr))console.error(e);send(e.code||500,{error:e instanceof HttpErr?e.message:'เกิดข้อผิดพลาดภายในระบบ'})}
}).listen(PORT,()=>console.log('SLIDE 24 รันที่ http://localhost:'+PORT));
