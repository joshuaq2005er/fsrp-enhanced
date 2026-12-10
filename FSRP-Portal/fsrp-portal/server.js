import 'dotenv/config';
import {pipeline} from 'node:stream/promises';
import express from 'express'; import session from 'express-session'; import pg from 'pg'; import connectPg from 'connect-pg-simple'; import {randomUUID,randomBytes} from 'node:crypto'; import {Client,GatewayIntentBits} from 'discord.js'; import {S3Client,PutObjectCommand,GetObjectCommand,HeadObjectCommand,DeleteObjectCommand} from '@aws-sdk/client-s3'; import {getSignedUrl} from '@aws-sdk/s3-request-presigner';
const E=process.env; for(const k of ['BASE_URL','DISCORD_CLIENT_ID','DISCORD_CLIENT_SECRET','OWNER_ID','SESSION_SECRET','DATABASE_URL','S3_BUCKET']) if(!E[k]) throw Error('Missing '+k);
const pool=new pg.Pool({connectionString:E.DATABASE_URL}); const q=(s,p=[])=>pool.query(s,p); const app=express(); app.set('trust proxy',1); app.use(express.json({limit:'64kb'}));
await q(`CREATE TABLE IF NOT EXISTS people(id text PRIMARY KEY, username text NOT NULL, display text, roblox text DEFAULT '', callsign text DEFAULT '', dept text DEFAULT 'CIV', rank text DEFAULT 'Member', archived boolean DEFAULT false); CREATE TABLE IF NOT EXISTS evidence(id uuid PRIMARY KEY, author text REFERENCES people(id), dept text, title text, tags text, kind text, created timestamptz DEFAULT now(), archived boolean DEFAULT false, ready boolean DEFAULT false, object_key text, mime text); CREATE TABLE IF NOT EXISTS audit(id bigserial PRIMARY KEY, actor text, action text, target text, created timestamptz DEFAULT now());`);
app.use(session({store:new (connectPg(session))({pool,createTableIfMissing:true}),secret:E.SESSION_SECRET,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'lax',secure:E.BASE_URL.startsWith('https:')}}));
const s3=new S3Client({region:E.AWS_REGION||'us-east-1',requestChecksumCalculation:'WHEN_REQUIRED',responseChecksumValidation:'WHEN_REQUIRED',...(E.S3_ENDPOINT?{endpoint:E.S3_ENDPOINT,forcePathStyle:true}:{})});
const departments=['FHP','HCSO','TPD']; const staff=['Patrol Staff','Supervisory Staff','Command Staff','Department Leadership']; const junior=Object.fromEntries(departments.map(d=>[d,staff.slice(0,3)])); const heads=Object.fromEntries(departments.map(d=>[d,staff[3]]));
await q(`CREATE TABLE IF NOT EXISTS memberships(person text REFERENCES people(id),dept text NOT NULL,rank text NOT NULL,callsign text DEFAULT '',PRIMARY KEY(person,dept)); CREATE TABLE IF NOT EXISTS portal_owners(id text PRIMARY KEY REFERENCES people(id)); CREATE TABLE IF NOT EXISTS portal_migrations(name text PRIMARY KEY);`);
await q(`WITH first_run AS (INSERT INTO portal_migrations VALUES('multi-membership-v1') ON CONFLICT DO NOTHING RETURNING name) INSERT INTO memberships(person,dept,rank,callsign) SELECT id,dept,rank,callsign FROM people CROSS JOIN first_run WHERE dept IN ('FHP','HCSO','TPD','DA') ON CONFLICT DO NOTHING`);
await q(`UPDATE memberships SET rank=CASE WHEN rank IN ('Member','Trooper','Deputy','Officer') THEN 'Patrol Staff' WHEN rank='Supervisor' THEN 'Supervisory Staff' WHEN rank='Commander' THEN 'Command Staff' WHEN (dept='FHP' AND rank='Colonel') OR (dept='HCSO' AND rank='Sheriff') OR (dept='TPD' AND rank='Chief') THEN 'Department Leadership' ELSE 'Patrol Staff' END WHERE dept IN ('FHP','HCSO','TPD') AND rank NOT IN ('Patrol Staff','Supervisory Staff','Command Staff','Department Leadership')`);
const audit=(a,b,c)=>q('INSERT INTO audit(actor,action,target) VALUES($1,$2,$3)',[a,b,c]); const owner=u=>u.id===E.OWNER_ID||u.extraOwner===true; const has=(u,d)=>d==='CIV'||u.memberships?.some(m=>m.dept===d); const admin=u=>owner(u)||has(u,'DA'); const canManage=(u,d)=>departments.includes(d)&&(admin(u)||u.memberships?.some(m=>m.dept===d&&m.rank===heads[d])); const command=u=>departments.some(d=>canManage(u,d)); const canReview=(u,d)=>admin(u)||u.memberships?.some(m=>m.dept===d&&['Command Staff','Department Leadership'].includes(m.rank)); const view=(u,r)=>u.id===r.author||canReview(u,r.dept); const safe=(x,n=200)=>String(x??'').slice(0,n);
async function hydrate(u){if(!u)return u;u.memberships=(await q('SELECT dept,rank FROM memberships WHERE person=$1 ORDER BY dept',[u.id])).rows;u.extraOwner=!!(await q('SELECT 1 FROM portal_owners WHERE id=$1',[u.id])).rowCount;return u}
app.get('/login',(req,res)=>{req.session.state=randomBytes(32).toString('hex');res.redirect('https://discord.com/oauth2/authorize?'+new URLSearchParams({client_id:E.DISCORD_CLIENT_ID,redirect_uri:E.BASE_URL+'/callback',response_type:'code',scope:'identify',state:req.session.state}));});
app.get('/callback',async(req,res)=>{try{if(!req.session.state||req.query.state!==req.session.state)return res.sendStatus(403);delete req.session.state;const t=await fetch('https://discord.com/api/oauth2/token',{method:'POST',body:new URLSearchParams({client_id:E.DISCORD_CLIENT_ID,client_secret:E.DISCORD_CLIENT_SECRET,grant_type:'authorization_code',code:String(req.query.code),redirect_uri:E.BASE_URL+'/callback'} )}).then(r=>r.json());const u=await fetch('https://discord.com/api/users/@me',{headers:{Authorization:'Bearer '+t.access_token}}).then(r=>r.json());if(!u.id)return res.sendStatus(401);if(E.DISCORD_GUILD_ID&&E.DISCORD_BOT_TOKEN&&u.id!==E.OWNER_ID){const m=await fetch(`https://discord.com/api/guilds/${E.DISCORD_GUILD_ID}/members/${u.id}`,{headers:{Authorization:'Bot '+E.DISCORD_BOT_TOKEN}});if(!m.ok)return res.status(403).send('FSRP Discord membership required');}await q('INSERT INTO people(id,username,display) VALUES($1,$2,$3) ON CONFLICT(id) DO UPDATE SET username=excluded.username,display=excluded.display',[u.id,u.username,u.global_name||u.username]);req.session.regenerate(err=>{if(err)return res.sendStatus(500);req.session.uid=u.id;res.redirect('/');});}catch{res.sendStatus(500);}});
app.use('/api',async(req,res,next)=>{try{if(!['GET','HEAD'].includes(req.method)&&req.get('origin')!==E.BASE_URL)return res.sendStatus(403);const u=await hydrate((await q('SELECT * FROM people WHERE id=$1',[req.session.uid])).rows[0]);if(!u||u.archived&&!owner(u))return res.sendStatus(401);req.u=u;next();}catch(e){next(e);}});
app.get('/api/me',(r,s)=>s.json({...r.u,owner:owner(r.u),admin:admin(r.u),command:command(r.u),primaryOwner:r.u.id===E.OWNER_ID}));
app.post('/api/logout',(r,s)=>r.session.destroy(()=>s.sendStatus(204)));
await q(`CREATE TABLE IF NOT EXISTS join_requests(id uuid PRIMARY KEY, applicant text REFERENCES people(id), dept text NOT NULL, roblox text NOT NULL, note text NOT NULL, status text DEFAULT 'pending', reason text DEFAULT '', reviewer text, created timestamptz DEFAULT now()); DROP INDEX IF EXISTS pending_join_unique; CREATE UNIQUE INDEX IF NOT EXISTS pending_join_dept_unique ON join_requests(applicant,dept) WHERE status='pending';`);
const route=f=>(r,s,n)=>Promise.resolve(f(r,s)).catch(n);
async function listPeople(search){return (await q(`SELECT p.id,p.username,p.display,p.roblox,p.archived, (p.id=$1 OR EXISTS(SELECT 1 FROM portal_owners o WHERE o.id=p.id)) AS owner, COALESCE((SELECT json_agg(json_build_object('dept',m.dept,'rank',m.rank)) FROM memberships m WHERE m.person=p.id),'[]'::json) AS memberships FROM people p WHERE concat_ws(' ',p.id,p.username,p.display,p.roblox,(SELECT string_agg(concat_ws(' ',dept,rank),' ') FROM memberships WHERE person=p.id)) ILIKE $2 ORDER BY p.username LIMIT 100`,[E.OWNER_ID,'%'+safe(search,100)+'%'])).rows}
app.get('/api/people',route(async(r,s)=>{if(!admin(r.u))return s.sendStatus(403);s.json(await listPeople(r.query.q))}));
app.get('/api/directory',route(async(r,s)=>{const d=r.query.dept;if(!canManage(r.u,d))return s.sendStatus(403);s.json((await listPeople(r.query.q)).filter(p=>!p.archived&&!p.owner).map(p=>{const m=p.memberships.find(x=>x.dept===d);return {id:p.id,username:p.username,display:p.display,roblox:p.roblox,dept:m?d:'CIV',rank:m?.rank||'Member'}}))}));
app.post('/api/department/add',route(async(r,s)=>{const {dept:d,rank,id}=r.body;if(!canManage(r.u,d)||!(admin(r.u)?[...junior[d],heads[d]]:junior[d]).includes(rank))return s.sendStatus(403);const result=await q(`INSERT INTO memberships(person,dept,rank) SELECT id,$1,$2 FROM people WHERE id=$3 AND archived=false AND id<>$4 AND NOT EXISTS(SELECT 1 FROM portal_owners WHERE id=$3) ON CONFLICT(person,dept) DO UPDATE SET rank=excluded.rank WHERE $5 OR memberships.rank=ANY($6::text[])`,[d,rank,String(id),E.OWNER_ID,admin(r.u),junior[d]]);if(!result.rowCount)return s.sendStatus(409);await q(`UPDATE join_requests SET status='approved',reviewer=$1,reason='Direct assignment' WHERE applicant=$2 AND dept=$3 AND status='pending'`,[r.u.id,String(id),d]);await audit(r.u.id,'department assignment '+d,String(id));s.sendStatus(204)}));
app.post('/api/department/remove',route(async(r,s)=>{const {dept:d,id}=r.body;if(!canManage(r.u,d)||id===E.OWNER_ID)return s.sendStatus(403);const result=await q(`DELETE FROM memberships WHERE person=$1 AND dept=$2 AND ($3 OR rank=ANY($4::text[])) AND NOT EXISTS(SELECT 1 FROM portal_owners WHERE id=$1)`,[String(id),d,admin(r.u),junior[d]]);if(!result.rowCount)return s.sendStatus(409);await audit(r.u.id,'department removal '+d,String(id));s.sendStatus(204)}));
app.patch('/api/people/:id',route(async(r,s)=>{if(!admin(r.u)||r.params.id===E.OWNER_ID)return s.sendStatus(403);const p=await hydrate((await q('SELECT * FROM people WHERE id=$1',[r.params.id])).rows[0]);if(!p||owner(p)||(!owner(r.u)&&admin(p)))return s.sendStatus(403);const b=r.body;if(b.dept==='DA'){if(!owner(r.u))return s.sendStatus(403);if(b.remove)await q("DELETE FROM memberships WHERE person=$1 AND dept='DA'",[p.id]);else await q("INSERT INTO memberships(person,dept,rank) VALUES($1,'DA','Administrator') ON CONFLICT DO NOTHING",[p.id])}if(b.archived!==undefined)await q('UPDATE people SET archived=$2 WHERE id=$1',[p.id,b.archived===true]);if(b.roblox!==undefined)await q('UPDATE people SET roblox=$2 WHERE id=$1',[p.id,safe(b.roblox,80)]);await audit(r.u.id,'personnel update',p.id);s.sendStatus(204)}));
app.get('/api/owners',route(async(r,s)=>{if(!owner(r.u))return s.sendStatus(403);s.json({primary:E.OWNER_ID,additional:(await q('SELECT id FROM portal_owners ORDER BY id')).rows.map(x=>x.id)})}));
app.post('/api/owners',route(async(r,s)=>{if(r.u.id!==E.OWNER_ID)return s.sendStatus(403);const id=String(r.body.id);if(id===E.OWNER_ID||!/^\d{17,20}$/.test(id))return s.sendStatus(400);const c=await pool.connect();try{await c.query('BEGIN');await c.query('LOCK TABLE portal_owners IN EXCLUSIVE MODE');if(r.body.remove===true)await c.query('DELETE FROM portal_owners WHERE id=$1',[id]);else{const count=Number((await c.query('SELECT count(*) FROM portal_owners')).rows[0].count);if(count>=3){await c.query('ROLLBACK');return s.status(409).send('Owner limit reached')}const result=await c.query('INSERT INTO portal_owners SELECT id FROM people WHERE id=$1 AND archived=false ON CONFLICT DO NOTHING',[id]);if(!result.rowCount){await c.query('ROLLBACK');return s.sendStatus(409)}}await c.query('INSERT INTO audit(actor,action,target) VALUES($1,$2,$3)',[r.u.id,r.body.remove?'owner removed':'owner added',id]);await c.query('COMMIT');s.sendStatus(204)}catch(e){await c.query('ROLLBACK');throw e}finally{c.release()}}));
app.get('/api/join',route(async(r,s)=>{const rows=(await q(`SELECT j.*,p.username,p.display FROM join_requests j JOIN people p ON p.id=j.applicant WHERE j.applicant=$1 OR $2 OR j.dept=ANY($3::text[]) ORDER BY j.created DESC LIMIT 200`,[r.u.id,admin(r.u),departments.filter(d=>canManage(r.u,d))])).rows;s.json(rows)}));
app.post('/api/join',route(async(r,s)=>{const b=r.body;if(!departments.includes(b.dept)||has(r.u,b.dept)||admin(r.u)||!safe(b.note,1000).trim()||!safe(b.roblox,80).trim())return s.sendStatus(400);try{await q('INSERT INTO join_requests(id,applicant,dept,roblox,note) VALUES($1,$2,$3,$4,$5)',[randomUUID(),r.u.id,b.dept,safe(b.roblox,80),safe(b.note,1000)]);await audit(r.u.id,'join request',b.dept);s.sendStatus(201)}catch(e){if(e.code==='23505')return s.status(409).send('Pending request exists');throw e}}));
app.post('/api/join/:id/review',route(async(r,s)=>{const b=r.body;if(!['approved','denied'].includes(b.status)||!safe(b.reason,500).trim())return s.sendStatus(400);const c=await pool.connect();try{await c.query('BEGIN');const j=(await c.query('SELECT * FROM join_requests WHERE id=$1 FOR UPDATE',[r.params.id])).rows[0];if(!j||!canManage(r.u,j.dept)||j.applicant===E.OWNER_ID||j.status!=='pending'){await c.query('ROLLBACK');return s.sendStatus(403)}if(b.status==='approved'){if(!junior[j.dept].includes(b.rank)){await c.query('ROLLBACK');return s.sendStatus(400)}const a=await c.query(`INSERT INTO memberships(person,dept,rank) SELECT id,$1,$2 FROM people WHERE id=$3 AND archived=false AND NOT EXISTS(SELECT 1 FROM portal_owners WHERE id=$3) ON CONFLICT DO NOTHING`,[j.dept,b.rank,j.applicant]);if(!a.rowCount){await c.query('ROLLBACK');return s.sendStatus(409)}await c.query('UPDATE people SET roblox=$2 WHERE id=$1',[j.applicant,j.roblox])}await c.query('UPDATE join_requests SET status=$2,reason=$3,reviewer=$4 WHERE id=$1',[j.id,b.status,safe(b.reason,500),r.u.id]);await c.query('INSERT INTO audit(actor,action,target) VALUES($1,$2,$3)',[r.u.id,'join '+b.status,j.id]);await c.query('COMMIT');s.sendStatus(204)}catch(e){await c.query('ROLLBACK');throw e}finally{c.release()}}));
// Delete active and archived recordings after 7 days. Retry storage failures.
let retentionRunning=false,lastRetentionRun=0;
async function purgeExpiredEvidence(){
 if(retentionRunning||Date.now()-lastRetentionRun<60000)return;
 retentionRunning=true;lastRetentionRun=Date.now();
 try{
  const expired=(await q("SELECT id,object_key FROM evidence WHERE created <= now()-interval '7 days' ORDER BY created LIMIT 200")).rows;
  for(const item of expired){
   try{
    if(!/^evidence\/[0-9a-f-]{36}\.webm$/i.test(item.object_key||''))throw Error('Unexpected evidence key');
    await s3.send(new DeleteObjectCommand({Bucket:E.S3_BUCKET,Key:item.object_key}));
    await q('DELETE FROM evidence WHERE id=$1',[item.id]);
   }catch(e){console.error('Evidence retention failed:',item.id,e.name);}
  }
 }catch(e){console.error('Evidence retention scan failed:',e.name);}
 finally{retentionRunning=false;}
}
void purgeExpiredEvidence();
setInterval(()=>void purgeExpiredEvidence(),60000).unref();
app.use((req,res,next)=>{void purgeExpiredEvidence();next();});

app.get('/api/evidence',route(async(r,s)=>{const rows=(await q("SELECT e.*,p.username,p.display,p.roblox FROM evidence e JOIN people p ON p.id=e.author LEFT JOIN memberships m ON m.person=e.author AND m.dept=e.dept WHERE ready=true AND e.created > now()-interval '7 days' ORDER BY created DESC")).rows;let terms=String(r.query.q||'').toLowerCase().split(/\s+/).filter(Boolean);s.json(rows.filter(x=>view(r.u,x)&&terms.every(t=>Object.values(x).join(' ').toLowerCase().includes(t))&&(!r.query.from||x.created.toISOString().slice(0,10)>=r.query.from)&&(!r.query.to||x.created.toISOString().slice(0,10)<=r.query.to)&&(!r.query.status||r.query.status==='all'||x.archived===(r.query.status==='archived'))));}));
app.post('/api/evidence',route(async(r,s)=>{const b=r.body;if(!['bodycam','rto'].includes(b.kind)||!['video/webm','audio/webm'].includes(b.mime)||b.consent!==true)return s.sendStatus(400);const d=b.kind==='rto'?'CIV':b.dept;if(b.kind==='bodycam'&&(!departments.includes(d)||(!admin(r.u)&&!has(r.u,d))))return s.sendStatus(403);const id=randomUUID(),key='evidence/'+id+'.webm';await q('INSERT INTO evidence(id,author,dept,title,tags,kind,object_key,mime) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[id,r.u.id,d,safe(b.title),safe(b.tags,1000),b.kind,key,b.mime]);s.json({id,url:'/api/evidence/'+id+'/upload'});}));
// Authenticated same-origin upload: avoids browser-to-storage CORS and presigned PUT incompatibilities.
app.put('/api/evidence/:id/upload',express.raw({type:['video/webm','audio/webm'],limit:'50mb'}),route(async(r,s)=>{
 const x=(await q("SELECT * FROM evidence WHERE id=$1 AND author=$2 AND ready=false AND created > now()-interval '7 days'",[r.params.id,r.u.id])).rows[0];
 if(!x)return s.status(404).json({error:'Recording not found or already saved'});
 if(x.kind==='bodycam'&&!admin(r.u)&&!has(r.u,x.dept))return s.sendStatus(403);
 if(!Buffer.isBuffer(r.body)||!r.body.length||r.get('content-type')!==x.mime||r.body.length>50000000)return s.status(400).json({error:'Invalid recording or file exceeds 50 MB'});
 try{await s3.send(new PutObjectCommand({Bucket:E.S3_BUCKET,Key:x.object_key,Body:r.body,ContentType:x.mime,ContentLength:r.body.length}));}
 catch(e){const code=String(e.name||'StorageError').replace(/[^a-zA-Z0-9_-]/g,'').slice(0,60);console.error('Evidence storage PUT failed:',code,e.$metadata?.httpStatusCode||'');return s.status(502).json({error:code==='NoSuchBucket'?'Storage bucket not found. Check the private Supabase bucket name and Render S3_BUCKET setting.':'Storage upload failed: '+code});}
 await q('UPDATE evidence SET ready=true WHERE id=$1',[x.id]);await audit(r.u.id,'recording uploaded',x.id);s.sendStatus(204);
}));
app.post('/api/evidence/:id/finish',route(async(r,s)=>{const x=(await q("SELECT * FROM evidence WHERE id=$1 AND author=$2 AND created > now()-interval '7 days'",[r.params.id,r.u.id])).rows[0];if(!x)return s.sendStatus(404);const h=await s3.send(new HeadObjectCommand({Bucket:E.S3_BUCKET,Key:x.object_key}));if(!h.ContentLength)return s.sendStatus(400);await q('UPDATE evidence SET ready=true WHERE id=$1',[x.id]);await audit(r.u.id,'recording uploaded',x.id);s.sendStatus(204);}));
// Keep the storage bucket private. All native video seeking requests pass the same
// permission and retention checks as the original playback and download routes.
app.get('/api/evidence/:id/play',route(async(r,s)=>{
 const x=(await q("SELECT * FROM evidence WHERE id=$1 AND ready=true AND created > now()-interval '7 days'",[r.params.id])).rows[0];
 if(!x||!view(r.u,x))return s.sendStatus(404);
 await audit(r.u.id,'recording accessed',x.id);
 s.set('Cache-Control','private, no-store');s.json({url:'/api/evidence/'+encodeURIComponent(x.id)+'/stream'});
}));
app.get('/api/evidence/:id/stream',route(async(r,s)=>{
 const x=(await q("SELECT * FROM evidence WHERE id=$1 AND ready=true AND created > now()-interval '7 days'",[r.params.id])).rows[0];
 if(!x||!view(r.u,x))return s.sendStatus(404);
 if(!['video/webm','audio/webm'].includes(x.mime))return s.sendStatus(415);
 const controller=new AbortController();
 const close=()=>{if(!s.writableEnded)controller.abort()};s.on('close',close);
 let obj;
 try{
  const options={abortSignal:controller.signal};
  const key={Bucket:E.S3_BUCKET,Key:x.object_key};
  const meta=await s3.send(new HeadObjectCommand(key),options);
  const total=Number(meta.ContentLength);
  if(!Number.isSafeInteger(total)||total<=0)return s.sendStatus(404);
  s.set({'Accept-Ranges':'bytes','Cache-Control':'private, no-store','Content-Type':x.mime,'X-Content-Type-Options':'nosniff'});
  let start=0,end=total-1,partial=false;
  if(r.get('range')){
   const match=/^bytes=(\d*)-(\d*)$/.exec(r.get('range'));
   const invalid=()=>s.status(416).set('Content-Range','bytes */'+total).end();
   if(!match||(!match[1]&&!match[2]))return invalid();
   if(!match[1]){const suffix=Number(match[2]);if(!Number.isSafeInteger(suffix)||suffix<=0)return invalid();start=Math.max(0,total-suffix)}
   else{start=Number(match[1]);if(match[2])end=Math.min(Number(match[2]),total-1);if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start>=total||end<start)return invalid()}
   partial=true;
  }
  const length=end-start+1,contentRange=`bytes ${start}-${end}/${total}`;
  if(r.method==='HEAD'){
   s.status(partial?206:200);if(partial)s.set('Content-Range',contentRange);return s.set('Content-Length',String(length)).end();
  }
  await audit(r.u.id,'recording streamed',x.id);
  obj=await s3.send(new GetObjectCommand({...key,...(partial?{Range:`bytes=${start}-${end}`}:{})}),options);
  if(!obj.Body||Number(obj.ContentLength)!==length||(partial&&obj.ContentRange!==contentRange&&!(start===0&&end===total-1&&!obj.ContentRange))){
   obj.Body?.destroy?.();return s.status(502).type('application/json').json({error:'Storage did not return the requested byte range'});
  }
  if(controller.signal.aborted){obj.Body.destroy?.();return}
  s.status(partial?206:200);if(partial)s.set('Content-Range',contentRange);
  s.set('Content-Length',String(length));
  await pipeline(obj.Body,s);
 }catch(e){
  obj?.Body?.destroy?.();
  if(controller.signal.aborted||s.destroyed)return;
  console.error('Recording stream failed:',e.name||'StorageError');
  if(s.headersSent)s.destroy();else s.removeHeader('Content-Length');s.removeHeader('Content-Range');if(!s.headersSent&&!s.destroyed)s.status(502).type('application/json').json({error:'Recording playback unavailable'});
 }finally{s.removeListener('close',close)}
}));
app.get('/api/evidence/:id/download',route(async(r,s)=>{const x=(await q("SELECT * FROM evidence WHERE id=$1 AND ready=true AND created > now()-interval '7 days'",[r.params.id])).rows[0];if(!x||!view(r.u,x))return s.sendStatus(404);const obj=await s3.send(new GetObjectCommand({Bucket:E.S3_BUCKET,Key:x.object_key}));await audit(r.u.id,'recording downloaded',x.id);s.set('Cache-Control','private, no-store');s.attachment('FSRP-'+x.kind+'-'+x.id+'.webm');s.type(x.mime);obj.Body.on('error',()=>s.destroy());obj.Body.pipe(s)}));
app.patch('/api/evidence/:id',route(async(r,s)=>{const x=(await q("SELECT * FROM evidence WHERE id=$1 AND ready=true AND created > now()-interval '7 days'",[r.params.id])).rows[0];if(!x||!view(r.u,x))return s.sendStatus(404);await q('UPDATE evidence SET archived=$2 WHERE id=$1',[x.id,r.body.archived===true]);await audit(r.u.id,r.body.archived?'archived':'restored',x.id);s.sendStatus(204);}));
app.get('/api/audit',async(r,s)=>{if(!admin(r.u))return s.sendStatus(403);s.json((await q('SELECT * FROM audit ORDER BY created DESC LIMIT 500')).rows);});

// Owner-only manual deletion, with three sequential server-validated confirmations.
const deletionChallenges=new Map();
const deletionChallengeKey=r=>r.sessionID+':'+r.params.id;
app.post('/api/evidence/:id/delete-confirm',route(async(r,s)=>{
 if(!owner(r.u))return s.sendStatus(403);
 if(!/^[0-9a-f-]{36}$/i.test(r.params.id))return s.sendStatus(400);
 const now=Date.now();for(const [k,v] of deletionChallenges)if(v.expires<=now)deletionChallenges.delete(k);
 const key=deletionChallengeKey(r),b=r.body||{};
 if(b.stage===1&&b.confirm===true){
  const row=(await q('SELECT id FROM evidence WHERE id=$1 AND ready=true',[r.params.id])).rows[0];if(!row)return s.sendStatus(404);
  if(deletionChallenges.size>=500&&!deletionChallenges.has(key))return s.sendStatus(503);
  const token=randomBytes(24).toString('hex');deletionChallenges.set(key,{token,stage:1,actor:r.u.id,expires:now+300000});return s.json({token});
 }
 const c=deletionChallenges.get(key);
 if(!c||c.actor!==r.u.id||c.expires<=now||c.token!==b.token||c.stage!==1||b.stage!==2||b.acknowledge!==true)return s.sendStatus(403);
 c.stage=2;c.token=randomBytes(24).toString('hex');s.json({token:c.token});
}));
app.delete('/api/evidence/:id',route(async(r,s)=>{
 if(!owner(r.u))return s.sendStatus(403);
 const key=deletionChallengeKey(r),c=deletionChallenges.get(key),b=r.body||{};
 if(!c||c.actor!==r.u.id||c.expires<=Date.now()||c.stage!==2||c.token!==b.token||b.stage!==3||b.confirmation!=='DELETE')return s.sendStatus(403);
 deletionChallenges.delete(key);
 const x=(await q('SELECT * FROM evidence WHERE id=$1 AND ready=true',[r.params.id])).rows[0];if(!x)return s.sendStatus(404);
 if(!/^evidence\/[0-9a-f-]{36}\.webm$/i.test(x.object_key||''))return s.sendStatus(409);
 try{await s3.send(new DeleteObjectCommand({Bucket:E.S3_BUCKET,Key:x.object_key}));}
 catch(e){console.error('Manual evidence deletion failed:',e.name);return s.status(502).json({error:'Cloud deletion failed; try again'});}
 const db=await pool.connect();try{await db.query('BEGIN');const result=await db.query('DELETE FROM evidence WHERE id=$1 RETURNING id',[x.id]);if(result.rowCount)await db.query('INSERT INTO audit(actor,action,target) VALUES($1,$2,$3)',[r.u.id,'permanent recording deletion',x.id]);await db.query('COMMIT');}catch(e){await db.query('ROLLBACK');throw e;}finally{db.release();}s.sendStatus(204);
}));

// Shared roleplay radio: opt-in, short push-to-talk clips, no background microphone capture.
// Recent clips are relayed from bounded RAM; archive copies use the private evidence bucket.
const validChannel=c=>typeof c==='string'&&/^[1-9][0-9]{0,3}$/.test(c);
const radioClips=[]; const radioMembers=new Map(); let radioSequence=Date.now()*1000;
const pruneRadio=()=>{const now=Date.now();while(radioClips.length&&(radioClips[0].expires<now||radioClips.length>40))radioClips.shift();for(const [k,v] of radioMembers)if(v.expires<now)radioMembers.delete(k)};
function radioMember(r){pruneRadio();const m=radioMembers.get(r.sessionID);return m&&m.id===r.u.id?m:null;}
app.post('/api/radio/join',route(async(r,s)=>{if(!validChannel(r.body.channel)||r.body.consent!==true)return s.sendStatus(400);pruneRadio();if(radioMembers.size>=200&&!radioMembers.has(r.sessionID))return s.sendStatus(503);radioMembers.set(r.sessionID,{id:r.u.id,username:r.u.username,name:r.u.display||r.u.username,channel:r.body.channel,expires:Date.now()+15000,last:0,busy:false});s.json({cursor:radioSequence});}));
app.post('/api/radio/leave',route(async(r,s)=>{radioMembers.delete(r.sessionID);s.sendStatus(204)}));
app.get('/api/radio/poll',route(async(r,s)=>{const m=radioMember(r);if(!m)return s.sendStatus(403);m.expires=Date.now()+15000;const cursor=Number(r.query.after)||0;s.set('Cache-Control','no-store');s.json({cursor:radioSequence,members:[...new Map([...radioMembers.values()].filter(v=>v.channel===m.channel).map(v=>[v.id,{id:v.id,username:v.username,name:v.name}])).values()],clips:radioClips.filter(x=>x.channel===m.channel&&x.seq>cursor).map(({bytes,expires,...x})=>x)});}));
app.get('/api/radio/clip/:id',route(async(r,s)=>{const m=radioMember(r);const clip=radioClips.find(x=>x.id===r.params.id&&x.channel===m?.channel);if(!clip)return s.sendStatus(404);s.set('Cache-Control','no-store');s.type('audio/webm').send(clip.bytes)}));
app.post('/api/radio/transmit',express.raw({type:'audio/webm',limit:'512kb'}),route(async(r,s)=>{
 const m=radioMember(r);if(!m||r.get('x-recording-consent')!=='yes')return s.sendStatus(403);
 if(m.busy||Date.now()-m.last<1000)return s.status(429).json({error:'Wait before transmitting again'});
 if(!Buffer.isBuffer(r.body)||r.body.length<1||r.body.length>512*1024)return s.sendStatus(400);
 m.busy=true;m.last=Date.now();m.expires=Date.now()+15000;
 const id=randomUUID(), key='evidence/'+id+'.webm';
 const clip={id,seq:++radioSequence,channel:m.channel,author:r.u.id,name:r.u.display||r.u.username,created:new Date().toISOString(),bytes:r.body,expires:Date.now()+120000};radioClips.push(clip);pruneRadio();
 try{await q('INSERT INTO evidence(id,author,dept,title,tags,kind,object_key,mime) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[id,r.u.id,'CIV','Radio transmission',m.channel,'rto',key,'audio/webm']);await s3.send(new PutObjectCommand({Bucket:E.S3_BUCKET,Key:key,Body:r.body,ContentType:'audio/webm',ContentLength:r.body.length}));await q('UPDATE evidence SET ready=true WHERE id=$1',[id]);await audit(r.u.id,'radio transmission archived',id);s.json({delivered:true,archived:true});}
 catch(e){console.error('Radio archive failed:',String(e.name||'StorageError'));s.json({delivered:true,archived:false,error:e.name==='NoSuchBucket'?'Storage bucket not found':'Cloud archive failed'});}
 finally{m.busy=false;}
}));

app.use(express.static('public'));app.use((e,r,s,n)=>{console.error(e.message);s.status(500).json({error:'Server error'});});app.listen(E.PORT||3000);
if(E.DISCORD_BOT_TOKEN){const bot=new Client({intents:[GatewayIntentBits.Guilds]});bot.once('ready',async()=>{if(E.DISCORD_GUILD_ID)await bot.application.commands.set([{name:'portal',description:'Open the FSRP portal'}],E.DISCORD_GUILD_ID);});bot.on('interactionCreate',async i=>{if(i.isChatInputCommand()&&i.commandName==='portal')await i.reply({content:E.BASE_URL,ephemeral:true});});bot.login(E.DISCORD_BOT_TOKEN).catch(console.error);}
