import { PDFDocument } from 'pdf-lib';

const DB_DEFAULT = 'https://duescan-df67e-default-rtdb.firebaseio.com';
const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'Permissions-Policy': 'camera=(self)', ...extra } });
const err = (message, status = 400, code) => json({ error: message, ...(code ? { code } : {}) }, status);
const now = () => Date.now();
const cleanUid = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const b64url = input => btoa(String.fromCharCode(...new Uint8Array(input))).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const enc = s => new TextEncoder().encode(s);
const decodeB64 = s => { let v=s.replace(/-/g,'+').replace(/_/g,'/'); v += '='.repeat((4-v.length%4)%4); return Uint8Array.from(atob(v), c => c.charCodeAt(0)); };

async function verifyIdToken(token, env) {
  const parts = token.split('.'); if (parts.length !== 3) throw Object.assign(new Error('Invalid login token'), { status: 401 });
  const header = JSON.parse(new TextDecoder().decode(decodeB64(parts[0])));
  const payload = JSON.parse(new TextDecoder().decode(decodeB64(parts[1])));
  if (header.alg !== 'RS256' || !header.kid || payload.aud !== (env.FIREBASE_PROJECT_ID || 'duescan-df67e') || payload.iss !== `https://securetoken.google.com/${env.FIREBASE_PROJECT_ID || 'duescan-df67e'}` || !payload.sub || payload.sub !== payload.user_id) throw Object.assign(new Error('Invalid Firebase ID token'), { status: 401 });
  const response = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com', { cf: { cacheTtl: 3600 } });
  if (!response.ok) throw Object.assign(new Error('Could not verify login token'), { status: 503 });
  const keys = await response.json(); const jwk = keys.keys?.find(k => k.kid === header.kid);
  if (!jwk) throw Object.assign(new Error('Login token key is no longer valid'), { status: 401 });
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decodeB64(parts[2]), enc(`${parts[0]}.${parts[1]}`));
  const t = Math.floor(Date.now()/1000);
  if (!valid || !payload.exp || payload.exp <= t || payload.iat > t+60 || !payload.auth_time || payload.auth_time > t+60) throw Object.assign(new Error('Login expired; sign in again'), { status: 401 });
  payload.uid = payload.sub; return payload;
}

let oauthCache = { token: '', until: 0 };
async function serviceToken(env) {
  if (oauthCache.token && oauthCache.until > Date.now()+60000) return oauthCache.token;
  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) throw Object.assign(new Error('FIREBASE_SERVICE_ACCOUNT_JSON Secret is not configured'), { status: 503 });
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  if (sa.project_id !== (env.FIREBASE_PROJECT_ID || 'duescan-df67e')) throw Object.assign(new Error('Service account project does not match duescan-df67e'), { status: 503 });
  const pem = sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, '');
  const key = await crypto.subtle.importKey('pkcs8', decodeB64(pem), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const iat = Math.floor(Date.now()/1000);
  const head = b64url(enc(JSON.stringify({ alg:'RS256', typ:'JWT' })));
  const claim = b64url(enc(JSON.stringify({ iss:sa.client_email, scope:'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email', aud:'https://oauth2.googleapis.com/token', iat, exp:iat+3600 })));
  const unsigned = `${head}.${claim}`;
  const signature = b64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc(unsigned)));
  const response = await fetch('https://oauth2.googleapis.com/token', { method:'POST', headers:{'content-type':'application/x-www-form-urlencoded'}, body:new URLSearchParams({ grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion:`${unsigned}.${signature}` }) });
  const data = await response.json(); if (!response.ok || !data.access_token) throw Object.assign(new Error('Firebase service account token exchange failed'), { status:503 });
  oauthCache = { token:data.access_token, until:Date.now()+Math.max(60,(data.expires_in||3600)-60)*1000 };
  return data.access_token;
}
function dbUrl(env, path) { const root = (env.FIREBASE_DATABASE_URL || DB_DEFAULT).replace(/\/$/,''); return `${root}/${path.split('/').map(encodeURIComponent).join('/')}.json`; }
async function dbRequest(env, path, method='GET', body, etag) {
  const token = await serviceToken(env);
  const headers = { authorization:`Bearer ${token}`, 'content-type':'application/json' };
  if (method === 'GET' && etag === 'GET_ETAG') headers['X-Firebase-ETag'] = 'true';
  else if (etag) headers['if-match'] = etag;
  const r = await fetch(dbUrl(env,path), { method, headers, ...(body !== undefined ? { body:JSON.stringify(body) } : {}) });
  const text = await r.text(); let data = null; try { data = text ? JSON.parse(text) : null; } catch {}
  if (!r.ok) throw Object.assign(new Error(`Firebase database request failed (${r.status})`), { status:r.status === 412 ? 409 : (r.status === 401 ? 503 : 502) });
  return { data, etag:r.headers.get('etag'), status:r.status };
}
const get = async (env,p) => (await dbRequest(env,p)).data;
const put = async (env,p,v) => dbRequest(env,p,'PUT',v);
const patch = async (env,p,v) => dbRequest(env,p,'PATCH',v);
const del = async (env,p) => dbRequest(env,p,'DELETE');
async function tx(env,path,fn) {
  for (let i=0;i<8;i++) {
    const cur = await dbRequest(env,path,'GET',undefined,'GET_ETAG');
    const next = fn(cur.data);
    if (next === undefined) return { committed:false, snapshot:cur.data };
    try {
      const result = await dbRequest(env,path,'PUT',next,cur.etag || 'null_etag');
      return { committed:true, snapshot:result.data };
    } catch(e) { if (e.status !== 409 || i===7) throw e; }
  }
  return { committed:false, snapshot:null };
}
async function authContext(request, env, admin=false) {
  const token = request.headers.get('authorization')?.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!token) throw Object.assign(new Error('Login required'), { status:401 });
  const decoded = await verifyIdToken(token, env); const uid = decoded.uid;
  if (admin && await get(env,`admins/${uid}`) !== true) throw Object.assign(new Error('Admin permission required'), { status:403 });
  return { decoded, uid };
}
async function parseBody(request, max=7_500_000) {
  const text = await request.text(); if (text.length > max) throw Object.assign(new Error('Request is too large'), { status:413 });
  try { return JSON.parse(text || '{}'); } catch { throw Object.assign(new Error('Invalid JSON body'), { status:400 }); }
}
async function account(request,env,c) {
  const email = String(c.decoded.email || ''); if (!email) return err('Verified email is required',400);
  const path=`users/${c.uid}`; let profile=await get(env,path);
  const safe=email.replace(/[^a-zA-Z0-9]/g,''); const candidates=[...new Set([`user_${safe}`,`user_${safe.toLowerCase()}`,`user_${safe.toUpperCase()}`])];
  let legacyId=null, legacy=null;
  if (!profile) {
    for (const id of candidates) { if (id===c.uid) continue; const v=await get(env,`users/${id}`); if (v) { legacyId=id; legacy=v; break; } }
    if (!legacy) { const users=await get(env,'users')||{}; for (const [id,v] of Object.entries(users)) if (id!==c.uid && id.startsWith('user_') && String(v?.email||'').toLowerCase()===email.toLowerCase()) { legacyId=id; legacy=v; break; } }
    const trial=await get(env,'settings/trialEnabled'); const expiry=(!legacy && trial !== false) ? now()+86400000 : Number(legacy?.expiry||0);
    profile={...(legacy||{}),email,joinedAt:legacy?.joinedAt||now(),lastLogin:now(),isPro:legacy?.isPro===true||expiry>now(),expiry,isBlocked:legacy?.isBlocked===true,usage:legacy?.usage||{},pdfCount:Number(legacy?.pdfCount||0)};
    await put(env,path,profile); if (legacyId) await del(env,`users/${legacyId}`);
  } else { profile={...profile,email,lastLogin:now()}; await patch(env,path,{email,lastLogin:profile.lastLogin}); }
  // Migrate a legacy email-keyed payment even when the UID profile already exists.
  const paymentIds=[...(legacyId?[legacyId]:[]),...candidates];
  const currentPayment=await get(env,`payments/${c.uid}`);
  if (!currentPayment) for (const oldId of [...new Set(paymentIds)]) {
    if (!oldId || oldId===c.uid) continue;
    const payment=await get(env,`payments/${oldId}`);
    if (payment) { await put(env,`payments/${c.uid}`,{...payment,userId:c.uid,migratedFrom:oldId}); await del(env,`payments/${oldId}`); break; }
  }
  if (profile.isBlocked) return err('This account is blocked',403);
  return json({ok:true,uid:c.uid,profile});
}
const DEFAULTS={scan:{isPremium:false,limit:10,limitEnabled:true,pageLimit:10},ocr:{isPremium:true},ocr_pdf:{isPremium:false,limit:1,limitEnabled:true,pageLimit:5},merge:{isPremium:false,limit:1,limitEnabled:true,fileLimit:2},split:{isPremium:false,limit:1,limitEnabled:true,pageLimit:1},compress:{isPremium:false,limit:3,limitEnabled:true,fileLimit:3},edit:{isPremium:true,limit:1,limitEnabled:true,pageLimit:3},organize:{isPremium:false,limit:1,limitEnabled:true,pageLimit:5},pdf2jpg:{isPremium:false,limit:1,limitEnabled:true,pageLimit:1},img2pdf:{isPremium:false,limit:5,limitEnabled:true,fileLimit:10},signature:{isPremium:true},lock:{isPremium:true},rename:{isPremium:true},magic_color:{isPremium:false,limit:2,limitEnabled:true,pageLimit:5},auto_crop:{isPremium:false,limit:3,limitEnabled:true,fileLimit:3},fast_ocr_pdf:{isPremium:false,limit:1,limitEnabled:true,pageLimit:3},pdf_to_word:{isPremium:false,limit:1,limitEnabled:true,pageLimit:5},word_to_pdf:{isPremium:false,limit:2,limitEnabled:true}};
async function usage(env,c,b) {
  const tool=String(b.tool||''), action=String(b.action||'check'), count=Number(b.count||1), subKey=String(b.subKey||'');
  if (!Object.hasOwn(DEFAULTS,tool)) return err('Unknown tool');
  if (!['check','increment','per_call'].includes(action)||!Number.isInteger(count)||count<1||count>500) return err('Invalid usage request');
  if (action==='per_call'&&!['fileLimit','pageLimit'].includes(subKey)) return err('Invalid per-operation limit type');
  const [profile,cfgRaw]=await Promise.all([get(env,`users/${c.uid}`),get(env,`settings/tools/${tool}`)]); const cfg={...DEFAULTS[tool],...(cfgRaw||{})};
  if (!profile||profile.isBlocked) return err('Account unavailable',403);
  const pro=profile.isPro===true&&Number(profile.expiry||0)>now();
  if (cfg.isMaintenance===true) return err('This tool is temporarily under maintenance',423,'maintenance');
  if (!pro&&cfg.isPremium===true) return err('This tool requires PRO',403,'premium');
  if (action==='per_call') { const limit=Number(cfg[subKey]); return json(!pro&&cfg.limitEnabled!==false&&limit>0&&count>limit?{allowed:false,reason:'per_call',limit}:{allowed:true}); }
  const date=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()); const p=`users/${c.uid}/dailyUsage/${date}/${tool}`;
  if (action==='check') { const used=Number(await get(env,p)||0), limit=Number(cfg.limit); return json(!pro&&cfg.limitEnabled!==false&&limit>0&&used+count>limit?{allowed:false,reason:'limit',used,limit}:{allowed:true,used,limit:pro?null:limit}); }
  if (pro||cfg.limitEnabled===false||!(Number(cfg.limit)>0)) return json({ok:true,pro});
  const result=await tx(env,p,v=>{const used=Number(v||0);return used+count>Number(cfg.limit)?undefined:used+count;});
  return result.committed?json({ok:true,used:Number(result.snapshot||0)}):json({ok:false,allowed:false,reason:'limit',used:Number(result.snapshot||0),limit:Number(cfg.limit)},409);
}
function daysFor(plan) { const p=String(plan||'').trim().toLowerCase().replace(/[_-]+/g,' ').replace(/\s+/g,' '); if (/yearly|annual|1 year/.test(p)) return 365; if (/monthly|1 month/.test(p)) return 30; const d=p.match(/(\d{1,4})\s*days?/); if(d)return Number(d[1]); const m=p.match(/(\d{1,3})\s*months?/); return m?Number(m[1])*30:0; }
async function redeem(env,c,b) {
  const code=String(b.code||'').trim().toUpperCase(); if(!/^[A-Z0-9_-]{4,40}$/.test(code)) return err('Invalid code format');
  let duration=0; const claim=await tx(env,`redeemCodes/${code}`,v=>{if(!v||v.isUsed===true||String(v.status||'').toLowerCase()==='used')return undefined;const t=now(),expires=Number(v.expiresAt||v.expiry||0);if((expires>0&&expires<=t)||v.isActive===false||['expired','disabled'].includes(String(v.status||'').toLowerCase()))return undefined;const minutes=Number(v.minutes||(Number(v.days||0)*1440));if(!Number.isFinite(minutes)||minutes<1||minutes>5256000)return undefined;duration=minutes;return {...v,isUsed:true,status:'used',usedBy:c.uid,usedAt:t};});
  if(!claim.committed||!duration) return err('Code invalid, expired, or already used',409);
  let expiry=0; const profile=await tx(env,`users/${c.uid}`,p=>{if(!p||p.isBlocked)return undefined;expiry=Math.max(now(),Number(p.expiry||0))+duration*60000;return {...p,isPro:true,expiry,planType:(claim.snapshot.displayText||`${duration} minutes`)+' PRO'};});
  if(!profile.committed){await patch(env,`redeemCodes/${code}`,{isUsed:false,status:'unused',usedBy:null,usedAt:null});return err('Account unavailable',403);}
  await put(env,`users/${c.uid}/history/${now()}`,{plan:`Redeem Code (${code})`,amount:0,date:now(),status:'approved'}); return json({ok:true,expiry});
}
async function paymentSubmit(env,c,b) {
  const utr=String(b.utr||'').trim(),amount=Number(b.amount),plan=String(b.plan||'').trim().slice(0,80);
  if(!/^[A-Za-z0-9]{10,30}$/.test(utr)||!Number.isFinite(amount)||amount<=0||amount>1000000||!plan)return err('Invalid payment details');
  const profile=await get(env,`users/${c.uid}`); if(!profile||profile.isBlocked)return err('Account blocked',403);
  const result=await tx(env,`payments/${c.uid}`,old=>old?.status==='pending'?undefined:{userId:c.uid,name:String(profile.name||c.decoded.email||'User').slice(0,100),utr,amount,plan,status:'pending',type:'topup',timestamp:now()});
  return result.committed?json({ok:true}):err('A payment request is already pending',409);
}
async function adminAction(env,c,b) {
  const action=String(b.action||''), uid=String(b.userId||b.uid||''); if(!cleanUid(uid))return err('Invalid target user ID'); const up=`users/${uid}`;
  if(action==='approvePayment') {
    const utr=String(b.utr||'').trim(); if(!/^[A-Za-z0-9]{10,30}$/.test(utr))return err('Invalid UTR');
    const payments=await get(env,'payments')||{}; let path=`payments/${uid}`, payment=await get(env,path);
    const match=p=>p&&String(p.userId||uid)===uid&&String(p.utr??p.UTR??'').trim()===utr&&['pending','processing'].includes(String(p.status??'pending').toLowerCase());
    if(!match(payment)){let found=null;for(const [k,v] of Object.entries(payments)){if(match(v)){found=`payments/${k}`;payment=v;break;}if(v&&typeof v==='object')for(const [rk,rv] of Object.entries(v))if(match(rv)){found=`payments/${k}/${rk}`;payment=rv;break;}if(found)break;}if(found)path=found;}
    if(!match(payment))return err('Matching pending payment not found',409,'payment_record_not_found');
    const days=daysFor(payment.plan), amount=Number(payment.amount); if(!Number.isInteger(days)||days<1||days>3650||!Number.isFinite(amount)||amount<=0)return err('Payment plan or amount is invalid');
    const key=utr.replace(/[.#$\[\]/]/g,'_'); const claim=await tx(env,`transactions/${key}`,old=>old&&(old.utr!==utr||old.userId!==uid||old.status==='approved')?undefined:(old||{userId:uid,utr,amount,plan:payment.plan,status:'processing',date:now(),approvedBy:c.uid})); if(!claim.committed)return err('This UTR has already been used',409);
    const update=await tx(env,up,p=>{if(!p||p.isBlocked)return undefined;if(p.lastPaymentUTR===utr)return p;return {...p,isPro:true,expiry:Math.max(now(),Number(p.expiry||0))+days*86400000,planType:String(payment.plan||`${days} Days PRO`),lastPaymentUTR:utr,lastPaymentAt:now()};});
    if(!update.committed||!update.snapshot||update.snapshot.isBlocked){await del(env,`transactions/${key}`);return err('Target user profile missing or blocked',403);}
    await patch(env,`transactions/${key}`,{status:'approved',expiry:Number(update.snapshot.expiry||0),approvedAt:now(),approvedBy:c.uid}); await del(env,path); await put(env,`${up}/history/${now()}`,{plan:String(payment.plan||`${days} Days PRO`),amount,utr,date:now(),status:'approved'});
    return json({ok:true,userId:uid,isPro:true,expiry:Number(update.snapshot.expiry||0),days});
  }
  if(action==='grantPro'){const days=Number(b.days||30);if(!Number.isInteger(days)||days<1||days>3650)return err('Invalid PRO duration');const r=await tx(env,up,p=>!p||p.isBlocked?undefined:{...p,isPro:true,expiry:Math.max(now(),Number(p.expiry||0))+days*86400000,planType:`${days} Days PRO (Admin)`});return r.committed?json({ok:true,expiry:r.snapshot.expiry}):err('User profile not found or blocked',404);}
  if(action==='revokePro'){await patch(env,up,{isPro:false,expiry:0,planType:'FREE'});return json({ok:true});}
  if(action==='toggleBlock'){const blocked=b.blocked===true, p=await get(env,up);if(!p)return err('User profile not found',404);await patch(env,up,{isBlocked:blocked});return json({ok:true,isBlocked:blocked});}
  if(action==='resetUsage'){const p=await get(env,up);if(!p)return err('User profile not found',404);await patch(env,up,{usage:null,dailyUsage:null});return json({ok:true});}
  if(action==='resetPin'){const p=await get(env,up);if(!p)return err('User profile not found',404);const t=now();await put(env,`${up}/resetPin`,true);await put(env,`messages/${uid}/chats/${t}`,{sender:'admin',text:'🔓 Aapka PIN reset kar diya gaya hai. App khulte hi naya PIN set karein.',timestamp:t,status:'sent'});await patch(env,`messages/${uid}`,{lastMessage:'Admin: PIN reset',lastTimestamp:t,unreadByUser:true});return json({ok:true});}
  if(action==='rejectPayment'){const p=await get(env,`payments/${uid}`);if(!p)return err('Payment request not found',404);if(p.status==='processing')return err('Payment is currently being processed',409);await del(env,`payments/${uid}`);return json({ok:true});}
  return err('Unknown admin action');
}
async function fastOcr(request,env,c) {
  const key=env.OCR_API_KEY||env.OCR_SPACE_API_KEY; if(!key)return err('OCR_API_KEY Secret is not configured',503);
  const b=await parseBody(request,7_500_000), file=b.fileBase64, mime=b.mimeType;
  if(typeof file!=='string'||!file.length||file.length>5_600_000)return err('File is empty or too large; use a file under about 4 MB');
  if(!['image/jpeg','image/png','image/tiff','application/pdf'].includes(mime))return err('Unsupported file type. Use PDF, JPG, PNG, or TIFF');
  const clean=file.replace(/\s/g,'').replace(/^data:[^,]+,/,''); let bytes; try{bytes=Uint8Array.from(atob(clean),x=>x.charCodeAt(0));}catch{return err('Invalid base64 file data');}
  let pages=1, aspect=null; if(mime==='application/pdf'){try{const src=await PDFDocument.load(bytes);pages=src.getPageCount();const p=src.getPages()[0];if(p)aspect=p.getWidth()/p.getHeight();}catch{return err('Invalid or encrypted PDF');}}
  const profile=await get(env,`users/${c.uid}`),cfg={...(DEFAULTS.fast_ocr_pdf||{}),...(await get(env,'settings/tools/fast_ocr_pdf')||{})}; if(!profile||profile.isBlocked)return err('Account unavailable or blocked',403);
  const pro=profile.isPro===true&&Number(profile.expiry||0)>now();if(cfg.isMaintenance)return err('Fast OCR is temporarily under maintenance',423);if(!pro&&cfg.isPremium)return err('Fast OCR requires an active PRO plan',403);
  const pageLimit=Number(cfg.pageLimit);if(!pro&&cfg.limitEnabled!==false&&pageLimit>0&&pages>pageLimit)return err(`Free users can process up to ${pageLimit} pages per Fast OCR request`,429);
  const date=new Intl.DateTimeFormat('en-CA',{timeZone:'AsisubKey||'');
  if (!Object.hasOwn(DEFAULTS,tool)) return err('Unknown tool');
  if (!['check','increment','per_call'].includes(action)||!Number.isInteger(count)||count<1||count>500) return err('Invalid usage request');
  if (action==='per_call'&&!['fileLimit','pageLimit'].includes(subKey)) return err('Invalid per-operation limit type');
  const [profile,cfgRaw]=await Promise.all([get(env,`users/${c.uid}`),get(env,`settings/tools/${tool}`)]); const cfg={...DEFAULTS[tool],...(cfgRaw||{})};
  if (!profile||profile.isBlocked) return err('Account unavailable',403);
  const pro=profile.isPro===true&&Number(profile.expiry||0)>now();
  if (cfg.isMaintenance===true) return err('This tool is temporarily under maintenance',423,'maintenance');
  if (!pro&&cfg.isPremium===true) return err('This tool requires PRO',403,'premium');
  if (action==='per_call') { const limit=Number(cfg[subKey]); return json(!pro&&cfg.limitEnabled!==false&&limit>0&&count>limit?{allowed:false,reason:'per_call',limit}:{allowed:true}); }
  const date=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()); const p=`users/${c.uid}/dailyUsage/${date}/${tool}`;
  if (action==='check') { const used=Number(await get(env,p)||0), limit=Number(cfg.limit); return json(!pro&&cfg.limitEnabled!==false&&limit>0&&used+count>limit?{allowed:false,reason:'limit',used,limit}:{allowed:true,used,limit:pro?null:limit}); }
  if (pro||cfg.limitEnabled===false||!(Number(cfg.limit)>0)) return json({ok:true,pro});
  const result=await tx(env,p,v=>{const used=Number(v||0);return used+count>Number(cfg.limit)?undefined:used+count;});
  return result.committed?json({ok:true,used:Number(result.snapshot||0)}):json({ok:false,allowed:false,reason:'limit',used:Number(result.snapshot||0),limit:Number(cfg.limit)},409);
}
function daysFor(plan) { const p=String(plan||'').trim().toLowerCase().replace(/[_-]+/g,' ').replace(/\s+/g,' '); if (/yearly|annual|1 year/.test(p)) return 365; if (/monthly|1 month/.test(p)) return 30; const d=p.match(/(\d{1,4})\s*days?/); if(d)return Number(d[1]); const m=p.match(/(\d{1,3})\s*months?/); return m?Number(m[1])*30:0; }
async function redeem(env,c,b) {
  const code=String(b.code||'').trim().toUpperCase(); if(!/^[A-Z0-9_-]{4,40}$/.test(code)) return err('Invalid code format');
  let duration=0; const claim=await tx(env,`redeemCodes/${code}`,v=>{if(!v||v.isUsed===true||String(v.status||'').toLowerCase()==='used')return undefined;const t=now(),expires=Number(v.expiresAt||v.expiry||0);if((expires>0&&expires<=t)||v.isActive===false||['expired','disabled'].includes(String(v.status||'').toLowerCase()))return undefined;const minutes=Number(v.minutes||(Number(v.days||0)*1440));if(!Number.isFinite(minutes)||minutes<1||minutes>5256000)return undefined;duration=minutes;return {...v,isUsed:true,status:'used',usedBy:c.uid,usedAt:t};});
  if(!claim.committed||!duration) return err('Code invalid, expired, or already used',409);
  let expiry=0; const profile=await tx(env,`users/${c.uid}`,p=>{if(!p||p.isBlocked)return undefined;expiry=Math.max(now(),Number(p.expiry||0))+duration*60000;return {...p,isPro:true,expiry,planType:(claim.snapshot.displayText||`${duration} minutes`)+' PRO'};});
  if(!profile.committed){await patch(env,`redeemCodes/${code}`,{isUsed:false,status:'unused',usedBy:null,usedAt:null});return err('Account unavailable',403);}
  await put(env,`users/${c.uid}/history/${now()}`,{plan:`Redeem Code (${code})`,amount:0,date:now(),status:'approved'}); return json({ok:true,expiry});
}
async function paymentSubmit(env,c,b) {
  const utr=String(b.utr||'').trim(),amount=Number(b.amount),plan=String(b.plan||'').trim().slice(0,80);
  if(!/^[A-Za-z0-9]{10,30}$/.test(utr)||!Number.isFinite(amount)||amount<=0||amount>1000000||!plan)return err('Invalid payment details');
  const profile=await get(env,`users/${c.uid}`); if(!profile||profile.isBlocked)return err('Account blocked',403);
  const result=await tx(env,`payments/${c.uid}`,old=>old?.status==='pending'?undefined:{userId:c.uid,name:String(profile.name||c.decoded.email||'User').slice(0,100),utr,amount,plan,status:'pending',type:'topup',timestamp:now()});
  return result.committed?json({ok:true}):err('A payment request is already pending',409);
}
async function adminAction(env,c,b) {
  const action=String(b.action||''), uid=String(b.userId||b.uid||''); if(!cleanUid(uid))return err('Invalid target user ID'); const up=`users/${uid}`;
  if(action==='approvePayment') {
    const utr=String(b.utr||'').trim(); if(!/^[A-Za-z0-9]{10,30}$/.test(utr))return err('Invalid UTR');
    const payments=await get(env,'payments')||{}; let path=`payments/${uid}`, payment=await get(env,path);
    const match=p=>p&&String(p.userId||uid)===uid&&String(p.utr??p.UTR??'').trim()===utr&&['pending','processing'].includes(String(p.status??'pending').toLowerCase());
    if(!match(payment)){let found=null;for(const [k,v] of Object.entries(payments)){if(match(v)){found=`payments/${k}`;payment=v;break;}if(v&&typeof v==='object')for(const [rk,rv] of Object.entries(v))if(match(rv)){found=`payments/${k}/${rk}`;payment=rv;break;}if(found)break;}if(found)path=found;}
    if(!match(payment))return err('Matching pending payment not found',409,'payment_record_not_found');
    const days=daysFor(payment.plan), amount=Number(payment.amount); if(!Number.isInteger(days)||days<1||days>3650||!Number.isFinite(amount)||amount<=0)return err('Payment plan or amount is invalid');
    const key=utr.replace(/[.#$\[\]/]/g,'_'); const claim=await tx(env,`transactions/${key}`,old=>old&&(old.utr!==utr||old.userId!==uid||old.status==='approved')?undefined:(old||{userId:uid,utr,amount,plan:payment.plan,status:'processing',date:now(),approvedBy:c.uid})); if(!claim.committed)return err('This UTR has already been used',409);
    const update=await tx(env,up,p=>{if(!p||p.isBlocked)return undefined;if(p.lastPaymentUTR===utr)return p;return {...p,isPro:true,expiry:Math.max(now(),Number(p.expiry||0))+days*86400000,planType:String(payment.plan||`${days} Days PRO`),lastPaymentUTR:utr,lastPaymentAt:now()};});
    if(!update.committed||!update.snapshot||update.snapshot.isBlocked){await del(env,`transactions/${key}`);return err('Target user profile missing or blocked',403);}
    await patch(env,`transactions/${key}`,{status:'approved',expiry:Number(update.snapshot.expiry||0),approvedAt:now(),approvedBy:c.uid}); await del(env,path); await put(env,`${up}/history/${now()}`,{plan:String(payment.plan||`${days} Days PRO`),amount,utr,date:now(),status:'approved'});
    return json({ok:true,userId:uid,isPro:true,expiry:Number(update.snapshot.expiry||0),days});
  }
  if(action==='grantPro'){const days=Number(b.days||30);if(!Number.isInteger(days)||days<1||days>3650)return err('Invalid PRO duration');const r=await tx(env,up,p=>!p||p.isBlocked?undefined:{...p,isPro:true,expiry:Math.max(now(),Number(p.expiry||0))+days*86400000,planType:`${days} Days PRO (Admin)`});return r.committed?json({ok:true,expiry:r.snapshot.expiry}):err('User profile not found or blocked',404);}
  if(action==='revokePro'){await patch(env,up,{isPro:false,expiry:0,planType:'FREE'});return json({ok:true});}
  if(action==='toggleBlock'){const blocked=b.blocked===true, p=await get(env,up);if(!p)return err('User profile not found',404);await patch(env,up,{isBlocked:blocked});return json({ok:true,isBlocked:blocked});}
  if(action==='resetUsage'){const p=await get(env,up);if(!p)return err('User profile not found',404);await patch(env,up,{usage:null,dailyUsage:null});return json({ok:true});}
  if(action==='resetPin'){const p=await get(env,up);if(!p)return err('User profile not found',404);const t=now();await put(env,`${up}/resetPin`,true);await put(env,`messages/${uid}/chats/${t}`,{sender:'admin',text:'🔓 Aapka PIN reset kar diya gaya hai. App khulte hi naya PIN set karein.',timestamp:t,status:'sent'});await patch(env,`messages/${uid}`,{lastMessage:'Admin: PIN reset',lastTimestamp:t,unreadByUser:true});return json({ok:true});}
  if(action==='rejectPayment'){const p=await get(env,`payments/${uid}`);if(!p)return err('Payment request not found',404);if(p.status==='processing')return err('Payment is currently being processed',409);await del(env,`payments/${uid}`);return json({ok:true});}
  return err('Unknown admin action');
}
async function fastOcr(request,env,c) {
  const key=env.OCR_API_KEY||env.OCR_SPACE_API_KEY; if(!key)return err('OCR_API_KEY Secret is not configured',503);
  const b=await parseBody(request,7_500_000), file=b.fileBase64, mime=b.mimeType;
  if(typeof file!=='string'||!file.length||file.length>5_600_000)return err('File is empty or too large; use a file under about 4 MB');
  if(!['image/jpeg','image/png','image/tiff','application/pdf'].includes(mime))return err('Unsupported file type. Use PDF, JPG, PNG, or TIFF');
  const clean=file.replace(/\s/g,'').replace(/^data:[^,]+,/,''); let bytes; try{bytes=Uint8Array.from(atob(clean),x=>x.charCodeAt(0));}catch{return err('Invalid base64 file data');}
  let pages=1, aspect=null; if(mime==='application/pdf'){try{const src=await PDFDocument.load(bytes);pages=src.getPageCount();const p=src.getPages()[0];if(p)aspect=p.getWidth()/p.getHeight();}catch{return err('Invalid or encrypted PDF');}}
  const profile=await get(env,`users/${c.uid}`),cfg={...(DEFAULTS.fast_ocr_pdf||{}),...(await get(env,'settings/tools/fast_ocr_pdf')||{})}; if(!profile||profile.isBlocked)return err('Account unavailable or blocked',403);
  const pro=profile.isPro===true&&Number(profile.expiry||0)>now();if(cfg.isMaintenance)return err('Fast OCR is temporarily under maintenance',423);if(!pro&&cfg.isPremium)return err('Fast OCR requires an active PRO plan',403);
  const pageLimit=Number(cfg.pageLimit);if(!pro&&cfg.limitEnabled!==false&&pageLimit>0&&pages>pageLimit)return err(`Free users can process up to ${pageLimit} pages per Fast OCR request`,429);
  const date=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date()), usagePath=`users/${c.uid}/dailyUsage/${date}/fast_ocr_pdf`, used=Number(await get(env,usagePath)||0), limit=Number(cfg.limit);
  if(!pro&&cfg.limitEnabled!==false&&limit>0&&used+1>limit)return err(`Daily Fast OCR limit reached (${used}/${limit})`,429);
  const form=new FormData();form.append('base64Image',`data:${mime};base64,${clean}`);form.append('language','auto');form.append('isCreateSearchablePdf','true');form.append('isSearchablePdfHideTextLayer','false');form.append('OCREngine','2');if(mime==='application/pdf')form.append('filetype','PDF');
  const ocr=await fetch('https://api.ocr.space/parse/image',{method:'POST',headers:{apikey:key,Accept:'application/json'},body:form,signal:AbortSignal.timeout(120000)});let result;try{result=await ocr.json();}catch{return err('OCR provider returned an invalid response',502);}
  if(!ocr.ok||result.IsErroredOnProcessing||!result.SearchablePDFURL)return err('OCR provider could not create the searchable PDF. Check API quota and input format.',502);
  let url;try{url=new URL(result.SearchablePDFURL);}catch{return err('OCR provider returned an invalid PDF link',502);}if(url.protocol!=='https:'||!/(^|\.)ocr\.space$/i.test(url.hostname))return err('OCR provider returned an untrusted PDF link',502);
  const download=await fetch(url,{signal:AbortSignal.timeout(60000)});if(!download.ok)return err('OCR completed but PDF download failed',502);let pdf=new Uint8Array(await download.arrayBuffer());if(pdf.length<5||new TextDecoder().decode(pdf.slice(0,5))!=='%PDF-')return err('OCR result was not a valid PDF',502);
  if(aspect){try{const source=await PDFDocument.load(pdf), out=await PDFDocument.create(), margin=25, foot=16;for(const page of source.getPages()){const {width,height}=page.getSize(), contentWidth=Math.min(width,height*aspect), embedded=await out.embedPage(page,{left:0,bottom:foot,right:contentWidth,top:height}), target=out.addPage([595.28,841.89]), aw=545.28, ah=791.89, scale=Math.min(aw/contentWidth,ah/(height-foot)), w=contentWidth*scale,h=(height-foot)*scale;target.drawPage(embedded,{x:(595.28-w)/2,y:8+(ah-h)/2,width:w,height:h});}pdf=await out.save();}catch{ /* Keep provider PDF if optional formatting cannot be applied. */ }}
  if(!pro&&cfg.limitEnabled!==false&&limit>0){const t=await tx(env,usagePath,v=>Number(v||0)+1);if(!t.committed)return err('Daily Fast OCR limit reached while processing',429);}
  return new Response(pdf,{status:200,headers:{'content-type':'application/pdf','content-disposition':'attachment; filename="Fast_OCR.pdf"','cache-control':'no-store'}});
}

export async function onRequest({ request, env, params }) {
  const path=Array.isArray(params.path)?params.path.join('/'):String(params.path||'');
  if(request.method==='OPTIONS')return new Response(null,{status:204,headers:{'access-control-allow-origin':new URL(request.url).origin,'access-control-allow-methods':'POST,GET,OPTIONS','access-control-allow-headers':'authorization,content-type','access-control-max-age':'86400'}});
  if(path==='health'&&request.method==='GET')return json({ok:true,service:'docuscan-api',backend:'firebase-realtime-database',project:env.FIREBASE_PROJECT_ID||'duescan-df67e'});
  if(request.method!=='POST')return err('Method not allowed',405);
  try {
    if(path==='fast-ocr'){const c=await authContext(request,env);return await fastOcr(request,env,c);}
    const c=await authContext(request,env,path==='admin');
    if(path==='account')return await account(request,env,c);
    const b=await parseBody(request,path==='fast-ocr'?7_500_000:256_000);
    if(path==='usage')return await usage(env,c,b);
    if(path==='redeem')return await redeem(env,c,b);
    if(path==='payment-submit')return await paymentSubmit(env,c,b);
    if(path==='admin')return await adminAction(env,c,b);
    return err('API route not found',404);
  } catch(e) { return err(e.message||'Request failed',e.status||500,e.code); }
}
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // Bhai agar /api nahi hai, toh site wali file dikha do
    if (!url.pathname.startsWith('/api/') && url.pathname !== '/api') {
      return env.ASSETS.fetch(request);
    }

    // Bhai /api/fast-ocr se 'fast-ocr' nikal lo
    const path = url.pathname.replace(/^\/api\/?/, '');
    return onRequest({
      request,
      env,
      ctx,
      params: { path: path ? path.split('/') : [] }
    });
  }
};
