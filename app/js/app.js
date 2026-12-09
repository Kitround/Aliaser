// ── State ─────────────────────────────────────────────────────────────────────
const state={
  accounts:[],
  aliases:[],
  filteredAliases:[],
  dataLoaded:false,
  isLoading:false,
  ovhZimbraPlatformIds:{},
  ovhZimbraAccountIds:{},
  slSuffixes:{},// { accountId: {suffixes:[], prefixSuggestion:'', mailboxId:0} }
  selectedSlSignedSuffix:null,
  selectedSlSuffix:null,
  lastSelectedAccountId:null,
  pendingDeleteAlias:null,
  searchQuery:'',
  sortKey:'name-asc',
  aliasSeen:{},// { "accountId|aliasAddress": epoch ms } — first sighting, persisted
  hiddenAliases:{},// { "accountId|aliasAddress": epoch ms } — SL aliases deleted here: paused, not shown
  notes:{},
  disabledAliases:[],
  credentials:{},
  addyContacts:{},// { aliasId: [{email, reverse}] }
  accountErrors:{},// { accountId: "human-readable problem" } — last fetch failure
};
const PROXY='./proxy.php';

// ── Auth wiring ───────────────────────────────────────────────────────────────
// 401 from the proxy → session gone/expired → bounce to the login page.
// Writes carry the session CSRF token (fetched once via ?action=csrf).
let _csrf='';
// On logout / session loss, wipe the locally cached alias list + notes so they
// aren't readable on the device after sign-out. (The cache holds no secrets,
// but it does hold aliases/notes that the login screen is meant to hide.)
function _redirectLogin(){try{localStorage.removeItem(ALIAS_CACHE_KEY);}catch(e){}location.href='login.php';}
function _checkAuth(res){if(res&&res.status===401){_redirectLogin();throw new Error('Authentication required');}return res;}
function _writeHeaders(){return{'Content-Type':'application/json','X-CSRF-Token':_csrf};}
async function loadCsrf(){
  try{
    const r=await fetch(PROXY+'?action=csrf',{headers:{'Cache-Control':'no-cache','Pragma':'no-cache'}});
    if(r.status===401){_redirectLogin();return;}
    const d=await r.json();_csrf=d&&d.csrf?d.csrf:'';
  }catch(e){console.error('Failed to load CSRF token:',e);}
}

// ── Server state ──────────────────────────────────────────────────────────────
async function loadServerState(){
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=state',{headers:{'Cache-Control':'no-cache','Pragma':'no-cache'}}));
    // A 5xx body parses as JSON too: without this it read as "no accounts" and
    // wiped the cached list.
    if(!res.ok)throw new Error('HTTP '+res.status);
    const data=await res.json();
    state.accounts=data.accounts||[];
    state.ovhZimbraPlatformIds=data.zimbraPlatformIds||{};
    state.disabledAliases=data.disabledAliases||[];
    state.aliasSeen=(data.aliasSeen&&typeof data.aliasSeen==='object'&&!Array.isArray(data.aliasSeen))?data.aliasSeen:{};
    state.hiddenAliases=(data.hiddenAliases&&typeof data.hiddenAliases==='object'&&!Array.isArray(data.hiddenAliases))?data.hiddenAliases:{};
    if(!Object.keys(state.ovhZimbraPlatformIds).length&&data.zimbraPlatformId){
      const firstOvh=state.accounts.find(a=>a.provider==='ovh');
      if(firstOvh)state.ovhZimbraPlatformIds[firstOvh.id]=data.zimbraPlatformId;
    }
    (data.consumerKeys||[]).forEach(({id,key})=>{
      const acc=state.accounts.find(a=>a.id===id);
      if(acc)acc.consumerKey=key;
    });
  }catch(e){
    console.error('Failed to load server state:',e);
    // Offline/unreachable: keep cached accounts (if any) so the cached alias
    // list stays usable instead of collapsing to "no accounts configured".
    if(!state.accounts.length)state.accounts=[];
  }
}
// Picks up what a popup saved since this tab loaded: disabled aliases, dates,
// platform ids, notes, Addy contacts. Accounts stay as they are: this tab
// manages them and may hold edits the server has not seen yet.
async function reloadShared(){
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=state',{headers:{'Cache-Control':'no-cache','Pragma':'no-cache'}}));
    if(!res.ok)throw new Error('HTTP '+res.status);
    const d=await res.json();
    if(Array.isArray(d.disabledAliases))state.disabledAliases=d.disabledAliases;
    if(d.aliasSeen&&typeof d.aliasSeen==='object'&&!Array.isArray(d.aliasSeen))state.aliasSeen={...d.aliasSeen,..._seenNew};
    if(d.hiddenAliases&&typeof d.hiddenAliases==='object'&&!Array.isArray(d.hiddenAliases))state.hiddenAliases=d.hiddenAliases;
    if(d.zimbraPlatformIds&&typeof d.zimbraPlatformIds==='object')Object.assign(state.ovhZimbraPlatformIds,d.zimbraPlatformIds);
  }catch(e){console.error('Failed to reload shared state:',e);}
  await Promise.all([loadNotes(),loadAddyContacts()]);
}

// The JSON stores are shared with the popups, so this tab never sends its whole
// copy of one: a popup's disabled alias, date or note saved meanwhile would be
// erased. Writes go to ?action=<store>-patch with only what changed, applied
// by the server to the file as it is now (applyStatePatch() / patchMap() in
// proxy.php). Resolves false after showing the error.
async function postStore(action,body,what){
  try{
    const res=_checkAuth(await fetch(PROXY+'?action='+action,{method:'POST',headers:_writeHeaders(),body:JSON.stringify(body)}));
    if(!res.ok)throw new Error('HTTP '+res.status);
    return true;
  }catch(e){
    console.error('Failed to save '+what+':',e);
    showError('Could not save '+what+': '+e.message);
    return false;
  }
}
// The account list and OVH consumer keys, which only this tab manages. The
// server merges top-level keys, so the keys not sent here are left as stored.
function saveServerState(){
  return postStore('state',{
    accounts:state.accounts.map(({consumerKey:_ck,token:_t,ovhAppKey:_k,ovhAppSecret:_s,...rest})=>rest),
    consumerKeys:state.accounts.filter(a=>a.consumerKey).map(a=>({id:a.id,key:a.consumerKey})),
  },'accounts');
}
// Disabled aliases, dates, platform ids, account flags: only what changed.
function patchState(patch){return postStore('state-patch',patch,'state');}
// First sightings recorded by stampSeen(), sent in one patch per refresh. Put
// back on failure so the next flush retries them.
async function saveSeen(){
  const seen=_seenNew;
  if(!Object.keys(seen).length)return;
  _seenNew={};
  if(!await patchState({seen}))_seenNew={...seen,..._seenNew};
}


// ── Notes persistence ─────────────────────────────────────────────────────────
async function loadNotes(){
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=notes',{headers:{'Cache-Control':'no-cache','Pragma':'no-cache'}}));
    const data=await res.json();
    if(!res.ok)throw new Error('HTTP '+res.status);
    state.notes=(data&&!Array.isArray(data))?data:{};
  }catch(e){console.error('Failed to load notes:',e);} // keep the cached notes on screen
}
// Only the notes that changed: {address: text, or null to delete}. Another
// client's notes survive, and a failed load here can no longer wipe the file.
function saveNotes(patch){return postStore('notes-patch',patch,'the note');}

// ── Addy contacts persistence ─────────────────────────────────────────────────
async function loadAddyContacts(){
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=addy-contacts',{headers:{'Cache-Control':'no-cache','Pragma':'no-cache'}}));
    const data=await res.json();
    if(!res.ok)throw new Error('HTTP '+res.status);
    state.addyContacts=(data&&typeof data==='object'&&!Array.isArray(data))?data:{};
  }catch(e){console.error('Failed to load addy contacts:',e);}
}
// One alias's contact list (null once empty), merged server-side like notes.
function saveAddyContacts(aliasId){
  const list=state.addyContacts[aliasId];
  return postStore('addy-contacts-patch',{[aliasId]:list&&list.length?list:null},'contacts');
}
function addyBuildReverseAddress(aliasEmail,recipientEmail){
  const at=aliasEmail.indexOf('@');
  const aliasLocal=aliasEmail.slice(0,at),aliasDomain=aliasEmail.slice(at+1);
  const rat=recipientEmail.indexOf('@');
  const recLocal=recipientEmail.slice(0,rat),recDomain=recipientEmail.slice(rat+1);
  return`${aliasLocal}+${recLocal}=${recDomain}@${aliasDomain}`;
}

// ── Credentials persistence ───────────────────────────────────────────────────
async function loadCredentials(){
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=credentials',{headers:{'Cache-Control':'no-cache','Pragma':'no-cache'}}));
    const data=await res.json();
    state.credentials=(data&&typeof data==='object'&&!Array.isArray(data))?data:{};
  }catch(e){console.error('Failed to load credentials:',e);state.credentials={};}
}
async function saveCredentials(creds){
  _checkAuth(await fetch(PROXY+'?action=credentials',{method:'POST',headers:_writeHeaders(),body:JSON.stringify(creds)}));
}

// Save per-account tokens to encrypted credentials.json (never in state.json).
// Always sends an entry per existing account (even empty) so the server-side
// merge can preserve existing secrets that the frontend cannot read back.
async function saveAccountCredentials(){
  const perAccount={};
  state.accounts.forEach(a=>{
    const c={};
    if(a.token)c.token=a.token;
    if(a.ovhAppKey)c.ovhAppKey=a.ovhAppKey;
    if(a.ovhAppSecret)c.ovhAppSecret=a.ovhAppSecret;
    perAccount[a.id]=c;
  });
  await saveCredentials({perAccount});
}

// Tokens are no longer returned by GET /credentials (security hardening).
// The server resolves them at request time using the accountId. The redacted
// response contains only booleans (hasToken / hasOvhAppKey / hasOvhAppSecret)
// which we mirror onto the account objects for UI status badges.
function mergeCredentialsIntoAccounts(){
  const perAccount=(state.credentials&&state.credentials.perAccount)||{};
  state.accounts.forEach(a=>{
    const c=perAccount[a.id]||{};
    a._hasToken       = !!c.hasToken;
    a._hasOvhAppKey   = !!c.hasOvhAppKey;
    a._hasOvhAppSecret= !!c.hasOvhAppSecret;
  });
}

// ── Proxy call with retry ─────────────────────────────────────────────────────
// Each provider words its errors its own way, quota messages included: OVH and
// Addy `message`, SimpleLogin and Haltman `error` (a string), Infomaniak
// `error:{code,description,errors[]}`, Cloudflare `errors[]`, and Addy's hourly
// limit is a plain-text body. An HTML page (a 429 from a rate limiter) says nothing.
function providerErrorText(d){
  if(typeof d==='string')return /^\s*</.test(d)?'':d.trim().slice(0,300);
  const e=d?.error;
  if(e&&typeof e==='object')return e.errors?.[0]?.description||e.description||e.code||'';
  return d?.message||e||d?.errors?.[0]?.message||'';
}
async function proxyCall(provider,method,path,body=null,extra={},retries=2){
  const payload={provider,method,path,...extra};
  if(body!==null&&body!==undefined)payload.body=body;
  for(let attempt=0;attempt<=retries;attempt++){
    try{
      const res=await fetch(PROXY,{method:'POST',headers:_writeHeaders(),body:JSON.stringify(payload)});
      if(res.status===401){_redirectLogin();throw new Error('Authentication required');}
      const text=await res.text();let data;try{data=JSON.parse(text)}catch{data=text||null}
      if(!res.ok){const m=providerErrorText(data);throw new Error(m?m+' (HTTP '+res.status+')':'HTTP '+res.status);}
      return data;
    }catch(e){
      const isNetworkErr=e instanceof TypeError||e.message==='Failed to fetch'||e.message.includes('NetworkError');
      // Only retry reads. A network error means the request may well have
      // reached the provider, so replaying a POST/PATCH would create a second
      // alias (or a second contact) with no way to tell.
      if(isNetworkErr&&attempt<retries&&method==='GET'){
        await new Promise(r=>setTimeout(r,500*(attempt+1)));
        continue;
      }
      throw e;
    }
  }
}

// ── OVH ───────────────────────────────────────────────────────────────────────
function getOvhConsumerKey(acc){return acc?.consumerKey||''}
function ovhIsAuthenticated(acc){return !!getOvhConsumerKey(acc)}

async function ovhCall(acc,method,path,body=null){
  const useV2=!path.startsWith('/auth/');
  const consumerKey=getOvhConsumerKey(acc);
  try{
    return await proxyCall('ovh',method,path,body,{consumerKey,useV2,accountId:acc?.id||'',appKey:acc?.ovhAppKey||'',appSecret:acc?.ovhAppSecret||''});
  }catch(e){
    if(e.message&&(e.message.includes('not been granted')||e.message.includes('NOT_GRANTED')||e.message.includes('INVALID_CREDENTIAL'))){
      if(acc){acc.consumerKey='';await patchState({consumerKeyUnset:[acc.id]});}
      throw new Error('OVH session expired — please re-authenticate in Settings.');
    }
    throw e;
  }
}

async function authenticate(appKey,appSecret){
  const payload={provider:'ovh',method:'POST',path:'/auth/credential',consumerKey:'',useV2:false,
    appKey:appKey||'',appSecret:appSecret||'',
    body:{accessRules:[
      {method:'GET',path:'/zimbra/*'},
      {method:'POST',path:'/zimbra/*'},
      {method:'DELETE',path:'/zimbra/*'},
    ],redirection:'https://www.ovh.com'}};
  const res=_checkAuth(await fetch(PROXY,{method:'POST',headers:_writeHeaders(),body:JSON.stringify(payload)}));
  const data=await res.json();
  if(!res.ok)throw new Error(data.message||data.error||'Auth failed');
  const validationUrl=data.validationUrl||data.validation_url||data.validationURL;
  const consumerKey=data.consumerKey||data.consumer_key;
  if(!validationUrl||!consumerKey)throw new Error('Invalid auth response: '+JSON.stringify(data));
  return{validationUrl,consumerKey};
}

async function getZimbraPlatform(acc){
  if(state.ovhZimbraPlatformIds[acc.id])return state.ovhZimbraPlatformIds[acc.id];
  const raw=await ovhCall(acc,'GET','/zimbra/platform');
  const p=Array.isArray(raw)?raw:(raw?.items||[]);
  if(!p[0]?.id)throw new Error('No Zimbra platform found');
  state.ovhZimbraPlatformIds[acc.id]=p[0].id;
  await patchState({zimbraPlatformIds:{[acc.id]:p[0].id}});
  return state.ovhZimbraPlatformIds[acc.id];
}

async function ovhGetZimbraAccountId(acc,pid){
  if(state.ovhZimbraAccountIds[acc.id])return state.ovhZimbraAccountIds[acc.id];
  const fa=acc.account.includes('@')?acc.account:acc.account+'@'+acc.domain;
  const rawAccounts=await ovhCall(acc,'GET','/zimbra/platform/'+pid+'/account');
  const accounts=Array.isArray(rawAccounts)?rawAccounts:(rawAccounts?.items||[]);
  const ao=accounts.find(a=>a.currentState?.email===fa);
  if(!ao?.id)throw new Error('Zimbra account not found for: '+fa);
  state.ovhZimbraAccountIds[acc.id]=ao.id;
  return ao.id;
}

async function getAnyWorkingZimbraPlatform(){
  const cached=Object.values(state.ovhZimbraPlatformIds);
  if(cached.length)return cached[0];
  const firstOvh=state.accounts.find(a=>a.provider==='ovh'&&ovhIsAuthenticated(a));
  if(!firstOvh)throw new Error('No authenticated OVH account');
  return getZimbraPlatform(firstOvh);
}

async function ovhFetchForAccount(acc){
  let pid;
  try{pid=await getZimbraPlatform(acc);}
  catch{
    try{pid=await getAnyWorkingZimbraPlatform();}
    catch(e){throw new Error('Cannot reach Zimbra platform for '+acc.label+': '+e.message);}
  }
  const zid=await ovhGetZimbraAccountId(acc,pid);
  const fa=acc.account.includes('@')?acc.account:acc.account+'@'+acc.domain;
  // Pagination is handled server-side by the proxy — single call returns the full list
  const raw=await ovhCall(acc,'GET','/zimbra/platform/'+pid+'/alias');
  const data=Array.isArray(raw)?raw:(raw?.items||[]);
  return data
    .map(o=>{
      const id=o.id,ae=o.currentState?.alias?.name;
      if(!id||!ae)return null;
      return{id,aliasAddress:ae,targetAddress:fa,provider:'ovh',accountId:acc.id,accountLabel:acc.label,
        _targetId:o.currentState?.alias?.targetAccountId||o.targetAccountId||''};
    })
    .filter(Boolean)
    .filter(a=>a._targetId?a._targetId===zid:a.aliasAddress.endsWith('@'+acc.domain))
    .map(({_targetId:_,...rest})=>rest);
}

async function ovhCreateAlias(acc,aliasName){
  let pid;
  try{pid=await getZimbraPlatform(acc);}
  catch{pid=await getAnyWorkingZimbraPlatform();}
  const zid=await ovhGetZimbraAccountId(acc,pid);
  const fa=acc.account.includes('@')?acc.account:acc.account+'@'+acc.domain;
  const fl=aliasName.includes('@')?aliasName:aliasName+'@'+acc.domain;
  const resp=await ovhCall(acc,'POST','/zimbra/platform/'+pid+'/alias',{targetSpec:{alias:fl,targetId:zid}});
  return{id:resp?.id||genId(),aliasAddress:fl,targetAddress:fa,provider:'ovh',accountId:acc.id,accountLabel:acc.label};
}

async function ovhDeleteAlias(alias,acc){
  const pid=await getZimbraPlatform(acc);
  await ovhCall(acc,'DELETE','/zimbra/platform/'+pid+'/alias/'+alias.id);
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function accForAlias(alias){return state.accounts.find(a=>a.id===alias.accountId)||{};}

// ── Infomaniak ────────────────────────────────────────────────────────────────
async function ikCall(acc,method,path,body=null){
  return proxyCall('infomaniak',method,path,body,{accountId:acc?.id||'',token:acc?.token||''});
}
async function ikFetchForAccount(acc){
  const mailbox=acc.account.includes('@')?acc.account.split('@')[0]:acc.account;
  const domain=acc.account.includes('@')?acc.account.split('@')[1]:acc.domain;
  const fa=mailbox+'@'+domain;
  const data=await ikCall(acc,'GET','/1/mail_hostings/'+acc.hostingId+'/mailboxes/'+mailbox+'/aliases');
  const list=data?.data?.aliases;
  if(!Array.isArray(list))throw new Error('Unexpected Infomaniak response');
  return list.map(alias=>{
    if(!alias)return null;
    const aliasAddress=alias.includes('@')?alias:alias+'@'+domain;
    return{id:alias,aliasAddress,targetAddress:fa,provider:'infomaniak',accountId:acc.id,accountLabel:acc.label};
  }).filter(Boolean);
}
async function ikCreateAlias(acc,aliasName){
  const mailbox=acc.account.includes('@')?acc.account.split('@')[0]:acc.account;
  const domain=acc.account.includes('@')?acc.account.split('@')[1]:acc.domain;
  const fa=mailbox+'@'+domain;
  const fl=aliasName.includes('@')?aliasName:aliasName+'@'+domain;
  const alias=fl.split('@')[0];
  await ikCall(acc,'POST','/1/mail_hostings/'+acc.hostingId+'/mailboxes/'+mailbox+'/aliases',{alias});
  return{id:alias,aliasAddress:fl,targetAddress:fa,provider:'infomaniak',accountId:acc.id,accountLabel:acc.label};
}
async function ikDeleteAlias(alias,acc){
  const mailbox=acc.account.includes('@')?acc.account.split('@')[0]:acc.account;
  const aliasName=alias.id.includes('@')?alias.id.split('@')[0]:alias.id;
  await ikCall(acc,'DELETE','/1/mail_hostings/'+acc.hostingId+'/mailboxes/'+mailbox+'/aliases/'+aliasName);
}

// ── SimpleLogin ───────────────────────────────────────────────────────────────
async function slCall(acc,method,path,body=null){
  return proxyCall('simplelogin',method,path,body,{accountId:acc?.id||'',token:acc?.token||''});
}

async function slFetchForAccount(acc){
  const aliases=[];
  let page=0;
  while(true){
    const data=await slCall(acc,'GET','/api/v2/aliases?page_id='+page);
    const items=data?.aliases||[];
    items.forEach(a=>{
      aliases.push({
        id:String(a.id),
        aliasAddress:a.email,
        targetAddress:acc.email||acc.label,
        provider:'simplelogin',
        accountId:acc.id,
        accountLabel:acc.label,
        disabled:!a.enabled,
        slNbForward:a.nb_forward||0,
        slNbReply:a.nb_reply||0,
        slNbBlock:a.nb_block||0,
        slLatestActivity:a.latest_activity||null,
        createdAt:toEpoch(a.creation_timestamp||a.creation_date),
      });
      // SimpleLogin holds the note: one cleared there must clear here too.
      if(a.note&&a.note.trim())state.notes[a.email]=a.note.trim();
      else delete state.notes[a.email];
    });
    if(items.length<20)break;
    page++;
  }
  return slDropHidden(aliases);
}

// SimpleLogin never lets a deleted address be created again: 30 days in its
// trash, then in the domain's trash, and only its website lifts that. So a
// delete from here pauses the alias and hides it (hiddenAliases in state.json),
// and creating the same address again brings it back (slRevive()).
// Hidden only while paused: re-enabled elsewhere, it shows again.
function slDropHidden(list){
  const back=[];
  const shown=list.filter(a=>{
    const k=seenKey(a);
    if(!state.hiddenAliases[k])return true;
    if(a.disabled)return false;
    back.push(k);delete state.hiddenAliases[k];return true;
  });
  if(back.length)patchState({hiddenUnset:back});
  return shown;
}
// After a 409 on create. The list search skips SimpleLogin's trash (a GET of
// /api/aliases/<id> does not), so a hit is a live alias of this account.
async function slRevive(acc,address,note){
  const found=(await slCall(acc,'POST','/api/v2/aliases?page_id=0',{query:address}))?.aliases?.find(a=>a.email===address);
  if(!found)throw new Error(address+' cannot be created again: SimpleLogin keeps a deleted address blocked. If it is on your own domain, remove it from that domain\'s trash on app.simplelogin.io first.');
  const alias={id:String(found.id),aliasAddress:address,targetAddress:acc.email||acc.label,provider:'simplelogin',accountId:acc.id,accountLabel:acc.label};
  const k=seenKey(alias),wasHidden=!!state.hiddenAliases[k];
  if(!found.enabled)await slToggleAlias(alias);
  // A deleted alias comes back with the new note, not the one it was deleted with.
  if(note||wasHidden){
    await slUpdateNote(alias,note);
    if(note)state.notes[address]=note;else delete state.notes[address];
  }
  if(wasHidden){delete state.hiddenAliases[k];await patchState({hiddenUnset:[k]});}
  return alias;
}

async function slGetOptions(acc){
  if(state.slSuffixes[acc.id]&&state.slSuffixes[acc.id].mailboxId)return state.slSuffixes[acc.id];
  const needsPremiumCheck=acc.isPremium===undefined||acc.isPremium===null;
  const [optData,mbData,userInfo]=await Promise.all([
    slCall(acc,'GET','/api/v5/alias/options'),
    acc.mailboxId?Promise.resolve(null):slCall(acc,'GET','/api/mailboxes'),
    needsPremiumCheck?slCall(acc,'GET','/api/user_info'):Promise.resolve(null),
  ]);
  const suffixes=optData?.suffixes||[];
  const prefixSuggestion=optData?.prefix_suggestion||'';
  let mailboxId=acc.mailboxId||0;
  if(!mailboxId){
    const def=(mbData?.mailboxes||[]).find(m=>m.default)||mbData?.mailboxes?.[0];
    if(def){mailboxId=def.id;}
  }
  if(needsPremiumCheck&&userInfo){
    acc.isPremium=!!(userInfo.is_premium);
    patchState({accountSet:{[acc.id]:{isPremium:acc.isPremium}}});
  }
  state.slSuffixes[acc.id]={suffixes,prefixSuggestion,mailboxId};
  return state.slSuffixes[acc.id];
}

async function slCreateAlias(acc,prefix='',note=''){
  const opts=await slGetOptions(acc);
  const selEl=document.getElementById('sl-suffix-select');
  const signedSuffix=selEl?.value||state.selectedSlSignedSuffix;
  let chosen;
  if(signedSuffix){
    chosen=opts.suffixes.find(s=>(s.signed_suffix||s['signed-suffix'])===signedSuffix)||opts.suffixes[0];
  }else{
    chosen=opts.suffixes[0];
  }
  if(!chosen)throw new Error('No SimpleLogin suffix available');
  const mailboxId=acc.mailboxId||opts.mailboxId||0;
  const body={alias_prefix:prefix||generateAliasName(),signed_suffix:chosen.signed_suffix||chosen['signed-suffix'],mailbox_ids:[mailboxId]};
  if(note)body.note=note;
  let data;
  try{data=await slCall(acc,'POST','/api/v3/alias/custom/new',body);}
  catch(e){
    if(!/\(HTTP 409\)$/.test(e.message))throw e;
    return slRevive(acc,body.alias_prefix.toLowerCase()+chosen.suffix,note);
  }
  if(!data?.email)throw new Error(data?.error||data?.message||JSON.stringify(data)||'SimpleLogin alias creation failed');
  return{
    id:String(data.id),
    aliasAddress:data.email,
    targetAddress:acc.email||acc.label,
    provider:'simplelogin',
    accountId:acc.id,
    accountLabel:acc.label,
  };
}

// Pauses only: deleteAlias() then hides it. See slDropHidden().
async function slDeleteAlias(alias){
  // toggle flips: a stale card may call enabled an alias already paused, which
  // the first call then re-enabled.
  if(!alias.disabled&&await slToggleAlias(alias))await slToggleAlias(alias);
}

async function slToggleAlias(alias){
  const data=await slCall(accForAlias(alias),'POST','/api/aliases/'+alias.id+'/toggle');
  return data?.enabled??false;
}

async function slUpdateNote(alias,note){
  await slCall(accForAlias(alias),'PATCH','/api/aliases/'+alias.id,{note:note||''});
}

async function slFetchContacts(alias){
  const contacts=[];
  let page=0;
  while(true){
    const data=await slCall(accForAlias(alias),'GET','/api/aliases/'+alias.id+'/contacts?page_id='+page);
    const items=data?.contacts||[];
    contacts.push(...items);
    if(items.length<20)break;
    page++;
  }
  return contacts;
}

async function slCreateContact(alias,email){
  const data=await slCall(accForAlias(alias),'POST','/api/aliases/'+alias.id+'/contacts',{contact:email});
  if(!data?.id&&!data?.existed)throw new Error(data?.error||'Failed to create contact');
  return data;
}

async function slToggleContact(contactId){
  const data=await slCall(accForAlias(_contactsAlias||{}),'POST','/api/contacts/'+contactId+'/toggle');
  return data?.block_forward??false;
}

// ── Addy ───────────────────────────────────────────────────────────────────
async function addyCall(acc,method,path,body=null){
  return proxyCall('addy',method,path,body,{accountId:acc?.id||'',token:acc?.token||''});
}

async function addyFetchForAccount(acc){
  // Refresh subscription tier from API
  try{
    const details=await addyCall(acc,'GET','/api/v1/account-details');
    const info=details?.data?.id?details.data:(details?.data?.[0]??null);
    if(info){
      const sub=info.subscription;
      const endsAt=info.subscription_ends_at;
      const isFree=!sub||sub==='free'||(endsAt&&new Date(endsAt)<new Date());
      if(acc.isFree!==!!isFree){acc.isFree=!!isFree;patchState({accountSet:{[acc.id]:{isFree:acc.isFree}}});}
    }
  }catch(_){}
  const aliases=[];
  let page=1;
  while(true){
    const data=await addyCall(acc,'GET','/api/v1/aliases?page[size]=100&page[number]='+page);
    const items=data?.data||[];
    items.forEach(a=>{
      // Filter by domain if one is configured on the account
      if(acc.domain&&a.domain!==acc.domain)return;
      const target=a.recipients?.[0]?.email||acc.email||acc.label;
      aliases.push({
        id:a.id,
        aliasAddress:a.email,
        targetAddress:target,
        provider:'addy',
        accountId:acc.id,
        accountLabel:acc.label,
        disabled:!a.active,
        addyNbForward:a.emails_forwarded||0,
        addyNbReply:a.emails_replied||0,
        addyNbSend:a.emails_sent||0,
        addyNbBlock:a.emails_blocked||0,
        createdAt:toEpoch(a.created_at),
      });
      // Addy holds the note: one cleared there must clear here too.
      if(a.description&&a.description.trim())state.notes[a.email]=a.description.trim();
      else delete state.notes[a.email];
    });
    const lastPage=data?.meta?.last_page||1;
    if(page>=lastPage)break;
    page++;
  }
  return aliases;
}

async function addyCreateAlias(acc,aliasName,note=''){
  const body={domain:acc.domain||'anonaddy.me'};
  if(aliasName)body.local_part=aliasName;
  if(note)body.description=note;
  const data=await addyCall(acc,'POST','/api/v1/aliases',body);
  if(!data?.data?.email)throw new Error(data?.message||'Addy alias creation failed');
  const a=data.data;
  const target=a.recipients?.[0]?.email||acc.email||acc.label;
  return{
    id:a.id,
    aliasAddress:a.email,
    targetAddress:target,
    provider:'addy',
    accountId:acc.id,
    accountLabel:acc.label,
  };
}

async function addyDeleteAlias(alias){
  await addyCall(accForAlias(alias),'DELETE','/api/v1/aliases/'+alias.id);
}

async function addyToggleAlias(alias,enable){
  const acc=accForAlias(alias);
  if(enable){
    await addyCall(acc,'POST','/api/v1/active-aliases',{id:alias.id});
  }else{
    await addyCall(acc,'DELETE','/api/v1/active-aliases/'+alias.id);
  }
}

async function addyUpdateNote(alias,note){
  await addyCall(accForAlias(alias),'PATCH','/api/v1/aliases/'+alias.id,{description:note||''});
}

// ── Cloudflare ────────────────────────────────────────────────────────────────
async function cfCall(acc,method,path,body=null){
  const data=await proxyCall('cloudflare',method,path,body,{accountId:acc?.id||'',token:acc?.token||''});
  // Cloudflare returns success:false with HTTP 200 for some errors
  if(data&&typeof data==='object'&&data.success===false){
    throw new Error(data.errors?.[0]?.message||'Cloudflare API error');
  }
  return data;
}

async function cfFetchForAccount(acc){
  // 50 is Cloudflare's maximum page size: past it, every rule sits on a later page.
  const rules=[];
  for(let page=1;;page++){
    const data=await cfCall(acc,'GET','/zones/'+acc.zoneId+'/email/routing/rules?per_page=50&page='+page);
    const batch=data?.result||[];
    rules.push(...batch);
    if(batch.length<50||page>=(data?.result_info?.total_pages||1))break;
  }
  return rules
    .filter(r=>r.matchers?.some(m=>m.type==='literal'&&m.field==='to'))
    .map(r=>{
      const matcher=r.matchers.find(m=>m.type==='literal'&&m.field==='to');
      const action=r.actions?.find(a=>a.type==='forward');
      const targetAddress=action?.value?.[0]||acc.targetAddress||acc.label;
      return{
        id:r.tag,
        aliasAddress:matcher.value,
        targetAddress,
        provider:'cloudflare',
        accountId:acc.id,
        accountLabel:acc.label,
        disabled:!r.enabled,
        cfPriority:r.priority||10,
      };
    });
}

async function cfCreateAlias(acc,aliasName){
  const localPart=aliasName.includes('@')?aliasName.split('@')[0]:aliasName;
  const aliasAddress=localPart+'@'+acc.domain;
  const body={
    name:localPart,
    enabled:true,
    matchers:[{type:'literal',field:'to',value:aliasAddress}],
    actions:[{type:'forward',value:[acc.targetAddress]}],
    priority:10,
  };
  const data=await cfCall(acc,'POST','/zones/'+acc.zoneId+'/email/routing/rules',body);
  const rule=data?.result;
  return{
    id:rule?.tag||genId(),
    aliasAddress,
    targetAddress:acc.targetAddress,
    provider:'cloudflare',
    accountId:acc.id,
    accountLabel:acc.label,
    cfPriority:10,
  };
}

async function cfDeleteAlias(alias,acc){
  await cfCall(acc,'DELETE','/zones/'+acc.zoneId+'/email/routing/rules/'+alias.id);
}

async function cfToggleAlias(alias,enable){
  const acc=accForAlias(alias);
  if(!acc.id)throw new Error('Account not found');
  const body={
    name:alias.aliasAddress.split('@')[0],
    enabled:enable,
    matchers:[{type:'literal',field:'to',value:alias.aliasAddress}],
    actions:[{type:'forward',value:[alias.targetAddress]}],
    priority:alias.cfPriority||10,
  };
  await cfCall(acc,'PUT','/zones/'+acc.zoneId+'/email/routing/rules/'+alias.id,body);
}

// ── Haltman ───────────────────────────────────────────────────────────────────
async function haltmanCall(acc,method,path,body=null){
  return proxyCall('haltman',method,path,body,{accountId:acc?.id||'',token:acc?.token||''});
}

async function haltmanFetchForAccount(acc){
  const items=[];
  let offset=0;
  const limit=100;
  for(;;){
    const data=await haltmanCall(acc,'GET',`/api/alias/list?limit=${limit}&offset=${offset}`);
    const batch=data?.items||[];
    for(const a of batch){
      items.push({
        id:String(a.id),
        aliasAddress:a.address,
        targetAddress:a.goto||'',
        provider:'haltman',
        accountId:acc.id,
        accountLabel:acc.label,
        disabled:!a.active,
      });
    }
    if(batch.length<limit)break;
    offset+=limit;
  }
  return items;
}

async function haltmanCreateAlias(acc,aliasName){
  const data=await haltmanCall(acc,'POST','/api/alias/create',{alias_handle:aliasName,alias_domain:acc.domain});
  const address=data?.data?.address||(aliasName+'@'+acc.domain);
  return{
    id:address,
    aliasAddress:address,
    targetAddress:data?.data?.goto||'',
    provider:'haltman',
    accountId:acc.id,
    accountLabel:acc.label,
  };
}

async function haltmanDeleteAlias(alias){
  await haltmanCall(accForAlias(alias),'POST','/api/alias/delete',{alias:alias.aliasAddress});
}

// Turn a raw provider/proxy error into a human-readable explanation.
// The HTTP status (appended as "(HTTP nnn)" by proxyCall) tells us the source.
function describeProviderError(e){
  const msg=(e&&e.message)||String(e||'');
  // "msg (HTTP 502)", or a bare "HTTP 502" when the body carried no message.
  const m=msg.match(/HTTP (\d{3})\)?$/);
  const code=m?parseInt(m[1],10):0;
  // Already-friendly messages thrown upstream (e.g. OVH session expired)
  if(/re-authenticate|session expired/i.test(msg))return msg;
  if(code>=500||code===0&&/network error/i.test(msg))
    return"The provider's service is currently unavailable — this is on their side, not your configuration. Try again later.";
  if(code===429)
    return"Too many requests — the provider is rate-limiting. Wait a moment and refresh.";
  if(code===401||code===403)
    return"Authentication failed — check this account's API token or keys in its settings.";
  if(code===404)
    return"Not found — the account configuration (hosting ID, zone, domain…) may be incorrect.";
  if(/network error/i.test(msg))
    return"Could not reach the provider — check the server's network connectivity.";
  return msg;
}

// ── Unified fetch ─────────────────────────────────────────────────────────────
// A card action must not run on the cached copy (see the alias-list click
// handler). _listsStarted settles once fetchAliases() has been called, or once
// boot gave up; _accountFetch then holds one promise per account, settled once
// that account's fresh list is in state.aliases (or its fetch failed).
const _accountFetch={};
const _cardWaiting=new Set(); // "accountId|address" of cards whose click is waiting
let _markListsStarted;
const _listsStarted=new Promise(r=>{_markListsStarted=r;});

// Progressive on an empty screen: each provider's results are merged and
// rendered as soon as they arrive, so a slow or failing provider doesn't block
// the others. With a list already shown (cache or earlier load) the fresh one is
// swapped in with the single render loadAliases() does at the end — per-provider
// repaints would reshuffle it under a date sort.
async function fetchAliases(){
  if(!state.accounts.length)return;
  const progressive=!state.aliases.length;
  state.dataLoaded=true;
  const fetchFor=acc=>{
    if(acc.provider==='ovh')return ovhFetchForAccount(acc);
    if(acc.provider==='infomaniak')return ikFetchForAccount(acc);
    if(acc.provider==='addy')return addyFetchForAccount(acc);
    if(acc.provider==='cloudflare')return cfFetchForAccount(acc);
    if(acc.provider==='haltman')return haltmanFetchForAccount(acc);
    return slFetchForAccount(acc);
  };
  const labelFor={ovh:'OVH',infomaniak:'IK',simplelogin:'SL',addy:'Addy',cloudflare:'Cloudflare',haltman:'Haltman'};
  const apiProviders=new Set(['simplelogin','addy','cloudflare']);
  // Drop aliases for accounts no longer in state.accounts
  const validIds=new Set(state.accounts.map(a=>a.id));
  state.aliases=state.aliases.filter(a=>validIds.has(a.accountId));
  const tasks=state.accounts.map(acc=>_accountFetch[acc.id]=
    fetchFor(acc)
      .then(list=>{
        delete state.accountErrors[acc.id];
        let next=state.aliases.filter(a=>a.accountId!==acc.id);
        // Single choke point for all six providers: an entry without an address
        // would blow up the sort and every render downstream.
        next=[...next,...list.filter(a=>a&&a.aliasAddress)];
        if(!apiProviders.has(acc.provider)){
          const disabledForAcc=state.disabledAliases.filter(d=>
            d.accountId===acc.id && !list.some(l=>l.aliasAddress===d.aliasAddress)
          );
          next=[...next,...disabledForAcc.map(d=>({...d,disabled:true}))];
        }
        state.aliases=next;
        stampSeen(next);
        sortAliases();
        applyFilter();if(progressive)scheduleRender();
      })
      .catch(e=>{
        const lbl=labelFor[acc.provider]||acc.provider;
        const friendly=describeProviderError(e);
        console.error(lbl+' ('+acc.label+'):',e);
        state.accountErrors[acc.id]=friendly;
        showError(lbl+' ('+acc.label+'): '+friendly);
      })
  );
  _markListsStarted();
  await Promise.allSettled(tasks);
  await saveSeen();
}

async function createAlias(aliasName,accountId,note=''){
  const acc=state.accounts.find(a=>a.id===accountId);
  if(!acc)throw new Error('Account not found');
  const isSL=acc.provider==='simplelogin';
  const isAddy=acc.provider==='addy';
  const domain=acc.domain||(acc.account?.includes('@')?acc.account.split('@')[1]:'');
  const fa=acc.account?.includes('@')?acc.account:acc.account+'@'+domain;
  const resolvedName=aliasName||generateAliasName();
  let fl;
  if(isSL)fl='Generating…';
  else if(isAddy)fl=aliasName?(aliasName+'@'+(acc.domain||'anonaddy.me')):'Generating…';
  else fl=resolvedName.includes('@')?resolvedName:resolvedName+'@'+domain;
  const placeholder={id:'__pending__'+genId(),aliasAddress:fl,targetAddress:isSL||isAddy?acc.label:fa,
    provider:acc.provider,accountId:acc.id,accountLabel:acc.label,pending:true,createdAt:Date.now()};
  state.aliases.unshift(placeholder);
  sortAliases();
  applyFilter();render();
  try{
    let newAlias;
    if(acc.provider==='infomaniak') newAlias=await ikCreateAlias(acc,resolvedName);
    else if(acc.provider==='simplelogin') newAlias=await slCreateAlias(acc,aliasName,note);
    else if(acc.provider==='addy') newAlias=await addyCreateAlias(acc,aliasName,note);
    else if(acc.provider==='cloudflare') newAlias=await cfCreateAlias(acc,resolvedName);
    else if(acc.provider==='haltman') newAlias=await haltmanCreateAlias(acc,resolvedName);
    else newAlias=await ovhCreateAlias(acc,resolvedName);
    // A revived SimpleLogin alias may already have a card (paused, or live).
    state.aliases=state.aliases.filter(a=>a===placeholder||!(a.aliasAddress===newAlias.aliasAddress&&a.accountId===newAlias.accountId));
    const idx=state.aliases.findIndex(a=>a.id===placeholder.id);
    if(idx!==-1)state.aliases[idx]=newAlias;
    else state.aliases.unshift(newAlias);
    stampSeen([newAlias]);
    sortAliases();
    if(note.trim()){state.notes[newAlias.aliasAddress]=note.trim();await saveNotes({[newAlias.aliasAddress]:note.trim()});}
    await saveSeen();
    applyFilter();render();
    return newAlias;
  }catch(e){
    state.aliases=state.aliases.filter(a=>a.id!==placeholder.id);
    applyFilter();render();
    throw e;
  }
}

async function deleteAlias(alias){
  const acc=state.accounts.find(a=>a.id===alias.accountId);
  if(!acc)throw new Error('Account not found');
  const backup=[...state.aliases];
  // By address, not id: disabled OVH/IK/Haltman entries carry no id, so an id
  // match would hide every disabled alias of the account.
  state.aliases=state.aliases.filter(a=>!(a.aliasAddress===alias.aliasAddress&&a.accountId===alias.accountId));
  applyFilter();render();
  try{
    // A disabled OVH/IK/Haltman alias was already deleted at the provider; it only
    // lives in disabledAliases, so dropping that entry is the whole delete.
    const localOnly=alias.disabled&&['ovh','infomaniak','haltman'].includes(alias.provider);
    if(localOnly){}
    else if(alias.provider==='infomaniak') await ikDeleteAlias(alias,acc);
    else if(alias.provider==='simplelogin') await slDeleteAlias(alias);
    else if(alias.provider==='addy') await addyDeleteAlias(alias);
    else if(alias.provider==='cloudflare') await cfDeleteAlias(alias,acc);
    else if(alias.provider==='haltman') await haltmanDeleteAlias(alias);
    else await ovhDeleteAlias(alias,acc);
    // Unconditional: a popup may have saved a note this tab never loaded.
    delete state.notes[alias.aliasAddress];
    await saveNotes({[alias.aliasAddress]:null});
    if(alias.provider==='addy'&&state.addyContacts[alias.id]){delete state.addyContacts[alias.id];saveAddyContacts(alias.id);}
    state.disabledAliases=state.disabledAliases.filter(d=>!(d.aliasAddress===alias.aliasAddress&&d.accountId===alias.accountId));
    // Recreating the same address later must count as a new alias, not resurrect
    // the old date.
    delete state.aliasSeen[seenKey(alias)];
    delete _seenNew[seenKey(alias)];
    const hide=alias.provider==='simplelogin'?{hiddenSet:{[seenKey(alias)]:Date.now()}}:{};
    Object.assign(state.hiddenAliases,hide.hiddenSet);
    await patchState({disabledUnset:[{accountId:alias.accountId,aliasAddress:alias.aliasAddress}],seenUnset:[seenKey(alias)],...hide});
  }catch(e){
    state.aliases=backup;
    applyFilter();render();
    throw e;
  }
}

async function disableAlias(alias){
  const acc=state.accounts.find(a=>a.id===alias.accountId);
  if(!acc)throw new Error('Account not found');
  const backup=[...state.aliases];
  const idx=state.aliases.findIndex(a=>a.id===alias.id&&a.accountId===alias.accountId);
  if(idx!==-1)state.aliases[idx]={...state.aliases[idx],disabled:true};
  applyFilter();render();
  try{
    if(alias.provider==='simplelogin'){
      await slToggleAlias(alias);
    }else if(alias.provider==='addy'){
      await addyToggleAlias(alias,false);
    }else if(alias.provider==='cloudflare'){
      await cfToggleAlias(alias,false);
    }else if(alias.provider==='infomaniak'){
      await ikDeleteAlias(alias,acc);
    }else if(alias.provider==='haltman'){
      await haltmanDeleteAlias(alias);
    }else{
      await ovhDeleteAlias(alias,acc);
    }
    // Only OVH/IK/Haltman store disabled state locally
    if(alias.provider!=='simplelogin'&&alias.provider!=='addy'&&alias.provider!=='cloudflare'){
      const{id:_,pending:__,...rest}=alias;
      const entry={...rest,disabled:true};
      if(!state.disabledAliases.some(d=>d.aliasAddress===rest.aliasAddress&&d.accountId===rest.accountId))
        state.disabledAliases.push(entry);
      await patchState({disabledSet:[entry]});
    }
  }catch(e){
    state.aliases=backup;
    applyFilter();render();
    throw e;
  }
}

async function enableAlias(alias){
  const acc=state.accounts.find(a=>a.id===alias.accountId);
  if(!acc)throw new Error('Account not found');
  const idx=state.aliases.findIndex(a=>a.aliasAddress===alias.aliasAddress&&a.accountId===alias.accountId);
  if(idx!==-1)state.aliases[idx]={...state.aliases[idx],pending:true,disabled:false};
  applyFilter();render();
  try{
    if(alias.provider==='simplelogin'){
      await slToggleAlias(alias);
      const i=state.aliases.findIndex(a=>a.aliasAddress===alias.aliasAddress&&a.accountId===alias.accountId);
      if(i!==-1)state.aliases[i]={...state.aliases[i],disabled:false,pending:false};
    }else if(alias.provider==='addy'){
      await addyToggleAlias(alias,true);
      const i=state.aliases.findIndex(a=>a.aliasAddress===alias.aliasAddress&&a.accountId===alias.accountId);
      if(i!==-1)state.aliases[i]={...state.aliases[i],disabled:false,pending:false};
    }else if(alias.provider==='cloudflare'){
      await cfToggleAlias(alias,true);
      const i=state.aliases.findIndex(a=>a.aliasAddress===alias.aliasAddress&&a.accountId===alias.accountId);
      if(i!==-1)state.aliases[i]={...state.aliases[i],disabled:false,pending:false};
    }else{
      const aliasName=alias.aliasAddress.includes('@')?alias.aliasAddress.split('@')[0]:alias.aliasAddress;
      const newAlias=acc.provider==='infomaniak'?await ikCreateAlias(acc,aliasName):acc.provider==='haltman'?await haltmanCreateAlias(acc,aliasName):await ovhCreateAlias(acc,aliasName);
      state.disabledAliases=state.disabledAliases.filter(d=>!(d.aliasAddress===alias.aliasAddress&&d.accountId===alias.accountId));
      const i=state.aliases.findIndex(a=>a.aliasAddress===alias.aliasAddress&&a.accountId===alias.accountId);
      if(i!==-1)state.aliases[i]=newAlias;
      await patchState({disabledUnset:[{accountId:alias.accountId,aliasAddress:alias.aliasAddress}]});
    }
    applyFilter();render();
  }catch(e){
    const i=state.aliases.findIndex(a=>a.aliasAddress===alias.aliasAddress&&a.accountId===alias.accountId);
    if(i!==-1)state.aliases[i]={...alias,disabled:true,pending:false};
    applyFilter();render();
    throw e;
  }
}

// ── Sorting ───────────────────────────────────────────────────────────────────
// Only SimpleLogin and Addy hand back a creation date. OVH, Infomaniak,
// Cloudflare and Haltman return none at all, so for those the date is the first
// time this install saw the alias (`aliasSeen` in state.json): exact for aliases
// created from here, "first sync after the update" for everything older — those
// share one timestamp and fall back to the alphabetical tiebreak.
const SORT_LS_KEY='aliaser_sort';
const SORT_DEFAULT='name-asc';
const SORTS={
  'name-asc' :{label:'Name A → Z',   cmp:(a,b)=>byName(a,b)},
  'name-desc':{label:'Name Z → A',   cmp:(a,b)=>byName(b,a)},
  'date-desc':{label:'Newest first', cmp:(a,b)=>dateOf(b)-dateOf(a)||byName(a,b)},
  'date-asc' :{label:'Oldest first', cmp:(a,b)=>dateOf(a)-dateOf(b)||byName(a,b)},
};
function byName(a,b){return (a.aliasAddress||'').localeCompare(b.aliasAddress||'');}
function seenKey(a){return a.accountId+'|'+a.aliasAddress;}
// Unix seconds (SimpleLogin) or a date string, ISO or space-separated (Addy —
// Safari rejects the space form). 0 when unusable: those sort last.
function toEpoch(v){
  if(typeof v==='number')return v>1e11?v:v*1000;
  if(!v)return 0;
  const t=Date.parse(String(v).replace(' ','T'));
  return isFinite(t)?t:0;
}
function dateOf(a){return a.createdAt||state.aliasSeen[seenKey(a)]||0;}
function sortAliases(){state.aliases.sort((SORTS[state.sortKey]||SORTS[SORT_DEFAULT]).cmp);}
// List separators (mobile only — hidden on desktop): a letter when sorting by
// name, the month when sorting by date.
const _monthFmt=new Intl.DateTimeFormat('en-US',{month:'short',year:'numeric'});
function groupOf(a){
  if(state.sortKey.indexOf('date')===0){
    const t=dateOf(a);
    return t?_monthFmt.format(new Date(t)):'Unknown date';
  }
  // A provider can hand back an alias with an empty address; indexing [0] on it
  // would throw and blank the whole list.
  return (a.aliasAddress||'?')[0].toUpperCase();
}
// Stamps every alias we have never seen before. Queues the new stamps instead of
// saving: a refresh calls this once per provider, one write at the end is enough.
let _seenNew={};
function stampSeen(list){
  list.forEach(a=>{
    const k=seenKey(a);
    if(!state.aliasSeen[k]){state.aliasSeen[k]=a.createdAt||Date.now();_seenNew[k]=state.aliasSeen[k];}
  });
}
try{const s=localStorage.getItem(SORT_LS_KEY);if(s&&SORTS[s])state.sortKey=s;}catch{}

function applyFilter(){
  const q=state.searchQuery.toLowerCase();
  state.filteredAliases=q?state.aliases.filter(a=>
    a.aliasAddress.toLowerCase().includes(q)||
    a.targetAddress.toLowerCase().includes(q)||
    (state.notes[a.aliasAddress]||'').toLowerCase().includes(q)
  ):[...state.aliases];
}
function canAddAlias(){return state.accounts.length>0}

// ── Render list ───────────────────────────────────────────────────────────────
function renderList(){
  const hasList=canAddAlias()&&state.dataLoaded&&state.filteredAliases.length>0;
  const listEl=document.getElementById('alias-list');
  if(!hasList){if(listEl.innerHTML)listEl.innerHTML='';return;}
  let html='';
  let currentGroup='';
  state.filteredAliases.forEach(a=>{
    const group=groupOf(a);
    if(group!==currentGroup){currentGroup=group;html+=`<div class="alias-letter">${esc(group)}</div>`;}
    const providerClass=
      a.provider==='infomaniak'?'ik':
      a.provider==='simplelogin'?'sl':
      a.provider==='addy'?'addy':
      a.provider==='cloudflare'?'cf':
      a.provider==='haltman'?'haltman':'ovh';
    const providerLabel=
      a.provider==='infomaniak'?'Infomaniak':
      a.provider==='simplelogin'?'SimpleLogin':
      a.provider==='addy'?'Addy':
      a.provider==='cloudflare'?'Cloudflare':
      a.provider==='haltman'?'Haltman':'OVH';
    html+=`
    <div class="alias-card${a.disabled?' alias-card-disabled':''}" data-id="${esc(a.id)}" data-account="${esc(a.accountId)}" data-address="${esc(a.aliasAddress)}" style="${a.pending?'opacity:.5;pointer-events:none':''}">
      <div class="alias-card-body">
        <div class="alias-address">${(s=>{const i=s.indexOf('@');return i<0?esc(s):esc(s.slice(0,i))+'<span class="alias-domain">'+esc(s.slice(i))+'</span>'})(a.aliasAddress)}</div>
        <div class="alias-target">
          <svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round">
            <line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>
          </svg>${esc(a.targetAddress)}
        </div>
        <div class="alias-badges">
          <span class="pbadge pbadge-${providerClass}">${providerLabel}</span>
          ${a.disabled?'<span class="badge-disabled">disabled</span>':''}
          ${state.accountErrors[a.accountId]?'<span class="badge-stale" title="Provider unreachable — showing the last cached copy"><svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>cached</span>':''}
          ${a.provider==='simplelogin'&&!a.disabled?`<span class="sl-stat" title="Forwarded">↓${Number(a.slNbForward)||0}</span><span class="sl-stat" title="Replied">↑${Number(a.slNbReply)||0}</span>${(a.slNbBlock||0)>0?`<span class="sl-stat sl-stat-block" title="Blocked">✕${Number(a.slNbBlock)||0}</span>`:''}`:'' }
          ${a.provider==='addy'&&!a.disabled?`<span class="addy-stat" title="Forwarded">↓${Number(a.addyNbForward)||0}</span><span class="addy-stat" title="Replied">↑${Number(a.addyNbReply)||0}</span><span class="addy-stat" title="Sent">→${Number(a.addyNbSend)||0}</span>${(a.addyNbBlock||0)>0?`<span class="addy-stat addy-stat-block" title="Blocked">✕${Number(a.addyNbBlock)||0}</span>`:''}`:''}
        </div>
        ${state.notes[a.aliasAddress]?`<div class="alias-note">${esc(state.notes[a.aliasAddress])}</div>`:'<div class="alias-note-empty">no description</div>'}
      </div>
      <div class="alias-actions">
        <button class="icon-btn copy-btn" title="Copy">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
        </button>
        ${(a.provider==='simplelogin'||a.provider==='addy')?`
        <button class="icon-btn contacts-btn" title="Contacts / Reverse aliases">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>
            <circle cx="9" cy="7" r="4"/>
            <path d="M23 21v-2a4 4 0 0 0-3-3.87"/>
            <path d="M16 3.13a4 4 0 0 1 0 7.75"/>
          </svg>
        </button>`:''}
        <button class="icon-btn edit-note-btn${state.notes[a.aliasAddress]?' has-note':''}" title="Edit note">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
            <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
          </svg>
        </button>
        <button class="icon-btn danger delete-btn" title="Delete">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <polyline points="3 6 5 6 21 6"/>
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>
          </svg>
        </button>
        ${a.disabled?`
        <button class="icon-btn enable-btn" title="Re-enable">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <polygon points="5 3 19 12 5 21 5 3"/>
          </svg>
        </button>`:`
        <button class="icon-btn disable-btn" title="Disable">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>
          </svg>
        </button>`}
      </div>
    </div>`;
  });
  listEl.innerHTML=html;
}

// ── Render settings account list ──────────────────────────────────────────────
function renderAccountList(){
  const el=document.getElementById('account-list');
  const lbl=document.getElementById('settings-accounts-label');
  lbl.style.display=state.accounts.length?'':'none';
  lbl.textContent=state.accounts.length>1?'Accounts':'Account';
  if(!state.accounts.length){
    el.innerHTML='';
    return;
  }
  el.innerHTML=state.accounts.map(acc=>{
    const cls=
      acc.provider==='infomaniak'?'ik':
      acc.provider==='simplelogin'?'sl':
      acc.provider==='addy'?'addy':
      acc.provider==='cloudflare'?'cf':
      acc.provider==='haltman'?'haltman':'ovh';
    const lbl=
      acc.provider==='infomaniak'?'Infomaniak':
      acc.provider==='simplelogin'?'SimpleLogin':
      acc.provider==='addy'?'Addy':
      acc.provider==='cloudflare'?'Cloudflare':
      acc.provider==='haltman'?'Haltman':'OVH';
    const displayName=(acc.provider==='addy'||acc.provider==='cloudflare')&&acc.email?acc.email:acc.label;
    let tierBadge='';
    if(acc.provider==='simplelogin'&&acc.isPremium!==undefined&&acc.isPremium!==null){
      tierBadge=acc.isPremium
        ?'<span class="account-item-badge badge-tier-premium">Premium</span>'
        :'<span class="account-item-badge badge-tier-free">Free</span>';
    }else if(acc.provider==='addy'&&acc.isFree!==undefined){
      tierBadge=acc.isFree
        ?'<span class="account-item-badge badge-tier-free">Free</span>'
        :'<span class="account-item-badge badge-tier-premium">Premium</span>';
    }
    const err=state.accountErrors[acc.id];
    const warnIcon=err?`<button class="icon-btn account-warn" data-account-id="${esc(acc.id)}" title="${esc(err)}">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
          <line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>
        </svg>
      </button>`:'';
    return`<div class="account-item${err?' account-item-warn':''}">
      ${warnIcon}
      <div class="account-item-info">
        <div class="account-item-name">${esc(displayName)}</div>
        <span class="account-item-badge badge-${cls}">${lbl}</span>${tierBadge}
      </div>
      <button class="icon-btn edit-account-btn" data-account-id="${esc(acc.id)}" title="Settings">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <circle cx="12" cy="12" r="3"/>
          <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
        </svg>
      </button>
      <button class="icon-btn default-btn${acc.isDefault?' default-active':''}" data-account-id="${esc(acc.id)}" title="${acc.isDefault?'Default account':'Set as default'}">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="${acc.isDefault?'currentColor':'none'}" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>
        </svg>
      </button>
      <button class="icon-btn danger remove-account-btn" data-account-id="${esc(acc.id)}" title="Remove">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <polyline points="3 6 5 6 21 6"/>
          <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>
        </svg>
      </button>
    </div>`;
  }).join('');
}

function removeAccount(id){
  const toClean=[
    ...state.aliases.filter(a=>a.accountId===id),
    ...state.disabledAliases.filter(a=>a.accountId===id),
  ];
  toClean.forEach(a=>delete state.notes[a.aliasAddress]);
  if(toClean.length)saveNotes(Object.fromEntries(toClean.map(a=>[a.aliasAddress,null])));
  toClean.filter(a=>a.provider==='addy'&&state.addyContacts[a.id]).forEach(a=>{delete state.addyContacts[a.id];saveAddyContacts(a.id);});
  state.accounts=state.accounts.filter(a=>a.id!==id);
  state.aliases=state.aliases.filter(a=>a.accountId!==id);
  state.filteredAliases=state.filteredAliases.filter(a=>a.accountId!==id);
  state.disabledAliases=state.disabledAliases.filter(a=>a.accountId!==id);
  Object.keys(state.aliasSeen).forEach(k=>{if(k.startsWith(id+'|'))delete state.aliasSeen[k];});
  Object.keys(_seenNew).forEach(k=>{if(k.startsWith(id+'|'))delete _seenNew[k];});
  Object.keys(state.hiddenAliases).forEach(k=>{if(k.startsWith(id+'|'))delete state.hiddenAliases[k];});
  delete state.ovhZimbraPlatformIds[id];
  delete state.ovhZimbraAccountIds[id];
  delete state.accountErrors[id];
  if(state.credentials&&state.credentials.perAccount)delete state.credentials.perAccount[id];
  saveServerState();
  // Also clears what a popup recorded for the account that this tab never saw.
  patchState({dropAccounts:[id]});
  saveAccountCredentials();
  if(state.accounts.length)saveCachedAliases();else clearCachedAliases();
  renderAccountList();
  render();
}

document.getElementById('account-list').addEventListener('click',e=>{
  const warnBtn=e.target.closest('.account-warn');
  if(warnBtn){const id=warnBtn.dataset.accountId;const msg=state.accountErrors[id];if(msg)showError(msg);return;}
  const removeBtn=e.target.closest('.remove-account-btn');
  if(removeBtn){
    const id=removeBtn.dataset.accountId;
    const acc=state.accounts.find(a=>a.id===id);
    // Irreversible: the stored token or OVH keys are erased with the account.
    if(acc&&confirm('Remove "'+acc.label+'"? Its stored API credentials are deleted and have to be entered again to add it back. Its aliases at the provider are not touched.'))removeAccount(id);
    return;
  }
  const defaultBtn=e.target.closest('.default-btn');
  if(defaultBtn){
    const id=defaultBtn.dataset.accountId;
    state.accounts.forEach(a=>a.isDefault=a.id===id);
    saveServerState();
    renderAccountList();
    return;
  }
  const editBtn=e.target.closest('.edit-account-btn');
  if(editBtn){openEditAccount(editBtn.dataset.accountId);return;}
});

// ── Render new alias account selector ────────────────────────────────────────
function renderAccountSelector(){
  const defaultAcc=state.accounts.find(a=>a.isDefault)||state.accounts[0];
  document.getElementById('new-alias-account-label').textContent=state.accounts.length>1?'Accounts':'Account';
  const pillsEl=document.getElementById('new-alias-account-pills');
  pillsEl.innerHTML=state.accounts.map(acc=>{
    const domain=
      acc.provider==='simplelogin'?'simplelogin':
      acc.provider==='addy'?(acc.label||'addy'):
      acc.provider==='cloudflare'?(acc.domain||'cloudflare'):
      acc.provider==='haltman'?(acc.domain||'haltman'):
      (acc.domain||(acc.account?.includes('@')?acc.account.split('@')[1]:''));
    return`<button type="button" class="account-pill${acc.id===defaultAcc?.id?' active':''}" data-account-id="${esc(acc.id)}">@${esc(domain)}</button>`;
  }).join('');
  document.getElementById('new-alias-account-field').style.display=
    state.accounts.length>1?'flex':'none';
}

function _getSelectedAccountId(){
  const active=document.querySelector('.account-pill.active');
  return active?.dataset.accountId||state.accounts[0]?.id||'';
}

// ── Render random suggestions ─────────────────────────────────────────────────
function populateSlSuffixDropdown(acc){
  const sel=document.getElementById('sl-suffix-select');
  const field=document.getElementById('sl-suffix-field');
  if(!sel||!field)return;
  const _opts=state.slSuffixes[acc.id];
  if(!_opts?.suffixes?.length){field.style.display='none';return;}
  const _all=acc.isPremium?_opts.suffixes:_opts.suffixes.filter(s=>!(s.is_custom||s.premium));
  const sorted=[..._all].sort((a,b)=>((b.is_custom||b.premium)?1:0)-((a.is_custom||a.premium)?1:0));
  if(!sorted.length){field.style.display='none';return;}
  const prev=state.selectedSlSuffix;
  sel.innerHTML=sorted.map(function(s){
    const label=(s.is_custom||s.premium)?'★ '+s.suffix:s.suffix;
    return'<option value="'+esc(s.signed_suffix||s['signed-suffix']||'')+'">'+esc(label)+'</option>';
  }).join('');
  // Restore previously selected value if still available, else use first
  const signed=sorted.find(s=>s.suffix===prev)?.signed_suffix||sorted[0]?.signed_suffix||sorted[0]?.['signed-suffix']||'';
  sel.value=signed;
  // Sync state to dropdown selection
  const chosen=sorted.find(s=>(s.signed_suffix||s['signed-suffix'])===sel.value)||sorted[0];
  state.selectedSlSuffix=chosen?.suffix||null;
  state.selectedSlSignedSuffix=chosen?.signed_suffix||chosen?.['signed-suffix']||null;
  field.style.display='';
}

// ── Main render ───────────────────────────────────────────────────────────────
function setRefreshSpin(on){document.querySelectorAll('.refresh-icon').forEach(el=>el.classList.toggle('spin-anim',on))}
// render() rebuilds the whole list's innerHTML. Coalesce the bursty callers —
// one per keystroke while searching, one per provider during a refresh — into a
// single repaint per frame.
let _renderQueued=false;
function scheduleRender(){
  if(_renderQueued)return;
  _renderQueued=true;
  requestAnimationFrame(()=>{_renderQueued=false;render();});
}
function render(){
  const loading=state.isLoading,ready=canAddAlias();
  // Show the spinner whenever we're loading and have nothing to display yet —
  // covers cold start and slow/bad connections (blank page otherwise). A
  // refresh with data already on screen keeps the list (progressive fetch).
  const showLoading=loading&&state.filteredAliases.length===0;
  const empty=ready&&state.dataLoaded&&!loading&&state.filteredAliases.length===0;
  document.getElementById('state-loading').classList.toggle('visible',showLoading);
  document.getElementById('state-config').classList.toggle('visible',!loading&&!ready);
  document.getElementById('state-empty').classList.toggle('visible',!showLoading&&!loading&&empty);
  renderList();
  document.getElementById('btn-add').style.display=ready?'inline-flex':'none';
  document.getElementById('mob-add').style.display=ready?'flex':'none';
  const countEl=document.getElementById('topbar-alias-count');
  if(countEl){
    if(state.aliases.length>0){countEl.textContent=state.aliases.length+' alias'+(state.aliases.length>1?'es':'');countEl.classList.add('visible')}
    else countEl.classList.remove('visible');
  }
}
function renderSettingsStatus(){
  const authed=state.accounts.some(a=>a.provider==='ovh'&&ovhIsAuthenticated(a));
  document.getElementById('auth-dot').className='status-dot '+(authed?'green':'orange');
  document.getElementById('auth-status-text').textContent=authed?'Authenticated':'Not authenticated';
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function genId(){return Date.now().toString(36)+Math.random().toString(36).slice(2)}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;')}
function showError(msg){document.getElementById('error-text').textContent=msg;document.getElementById('error-banner').classList.add('visible');setTimeout(()=>document.getElementById('error-banner').classList.remove('visible'),5000)}
function hideError(){document.getElementById('error-banner').classList.remove('visible')}

let _copyToastTimer=null;
function showCopyToast(anchorEl){
  const t=document.getElementById('copy-toast-global');
  if(anchorEl){const r=anchorEl.getBoundingClientRect();t.style.left=(r.left+r.width/2)+'px';t.style.top=(r.top-12)+'px';t.classList.add('anchored');}else{t.classList.remove('anchored');}
  t.classList.add('show');clearTimeout(_copyToastTimer);_copyToastTimer=setTimeout(()=>t.classList.remove('show'),1600);
}
async function copyText(text,anchorEl){
  try{await navigator.clipboard.writeText(text);showCopyToast(anchorEl);}
  catch{try{window.getSelection()?.removeAllRanges();const ta=document.createElement('textarea');ta.value=text;ta.style.cssText='position:fixed;top:0;left:0;opacity:0;pointer-events:none';document.body.appendChild(ta);ta.focus();ta.select();const ok=document.execCommand('copy');document.body.removeChild(ta);if(ok)showCopyToast(anchorEl);}catch{}}
}

let _pillTimer=null;
function showCreatedAliasPill(aliasAddress){
  const pill=document.getElementById('created-alias-pill');
  const txt=document.getElementById('created-alias-pill-text');
  if(!pill||!txt)return;
  txt.textContent=aliasAddress;
  // Re-trigger animation
  pill.classList.remove('visible');
  pill.offsetWidth;
  pill.classList.add('visible');
  clearTimeout(_pillTimer);
  _pillTimer=setTimeout(()=>pill.classList.remove('visible'),6000);
  pill.onclick=()=>scrollToAndHighlightAlias(aliasAddress);
}

function scrollToAndHighlightAlias(aliasAddress){
  const alias=state.aliases.find(a=>a.aliasAddress===aliasAddress);
  if(!alias)return;
  const card=document.querySelector(`.alias-card[data-id="${CSS.escape(alias.id)}"]`);
  if(!card)return;
  card.scrollIntoView({behavior:'smooth',block:'center'});
  card.classList.remove('alias-card-new');
  card.offsetWidth;
  card.classList.add('alias-card-new');
}

// ── Alias cache (stale-while-revalidate) ──────────────────────────────────────
// Caches the displayed alias list + notes in localStorage so the last-known
// list paints instantly on launch (no spinner / blank page on slow networks),
// then gets replaced by the live fetch. Never stores tokens or credentials.
const ALIAS_CACHE_KEY='aliaser_alias_cache_v1';
function loadCachedAliases(){
  try{
    const raw=localStorage.getItem(ALIAS_CACHE_KEY);
    if(!raw)return false;
    const data=JSON.parse(raw);
    // Need both accounts and aliases so canAddAlias() is true and the list renders.
    if(!data||!Array.isArray(data.accounts)||!data.accounts.length||!Array.isArray(data.aliases)||!data.aliases.length)return false;
    state.accounts=data.accounts;
    state.aliases=data.aliases;
    if(data.notes&&typeof data.notes==='object'&&!Array.isArray(data.notes))state.notes=data.notes;
    // Seen stamps too: without them a date sort has no date for OVH/IK/CF/Haltman.
    if(data.aliasSeen&&typeof data.aliasSeen==='object'&&!Array.isArray(data.aliasSeen))state.aliasSeen=data.aliasSeen;
    state.dataLoaded=true;
    sortAliases();
    applyFilter();
    return true;
  }catch{return false;}
}
function saveCachedAliases(){
  try{
    // Strip every credential field — only non-secret display data is cached.
    const accounts=state.accounts.map(({consumerKey:_ck,token:_t,ovhAppKey:_k,ovhAppSecret:_s,...rest})=>rest);
    const aliases=state.aliases.filter(a=>!a.pending);
    localStorage.setItem(ALIAS_CACHE_KEY,JSON.stringify({accounts,aliases,notes:state.notes,aliasSeen:state.aliasSeen}));
  }catch{}
}
function clearCachedAliases(){
  try{localStorage.removeItem(ALIAS_CACHE_KEY);}catch{}
}

// reload: the refresh button also re-reads what popups may have saved.
async function loadAliases(reload){
  if(!canAddAlias())return;
  state.isLoading=true;
  setRefreshSpin(true);hideError();
  try{if(reload)await reloadShared();await fetchAliases()}catch(e){showError(e.message)}
  finally{
    state.isLoading=false;setRefreshSpin(false);render();
    // Persist for instant load next time — but keep the previous cache if every
    // provider failed (e.g. offline), so we don't wipe usable data.
    const allFailed=state.accounts.length>0&&state.accounts.every(a=>state.accountErrors[a.id]);
    if(!allFailed)saveCachedAliases();
  }
}

function setThemeColor(dark){
  const meta=document.getElementById('theme-color-meta');
  if(meta)meta.content=dark?'#000000':'#0f0f0f';
}

// ── Settings ──────────────────────────────────────────────────────────────────
function openSettings(){
  setThemeColor(true);
  _pendingConsumerKey='';
  document.getElementById('section-add-ovh').style.display='none';
  document.getElementById('section-add-ik').style.display='none';
  document.getElementById('section-add-sl').style.display='none';
  document.getElementById('section-add-addy').style.display='none';
  document.getElementById('section-add-cf').style.display='none';
  document.getElementById('section-add-haltman').style.display='none';
  document.getElementById('section-edit-account').style.display='none';
  document.getElementById('section-accounts').style.display='';
  document.getElementById('auth-url-box').classList.remove('visible');
  document.getElementById('auth-url-actions').style.display='none';
  document.getElementById('auth-message').classList.remove('visible');
  document.getElementById('settings-modal-title').textContent='Settings';
  document.getElementById('close-settings').style.display='';
  document.getElementById('back-settings').style.display='none';
  renderAccountList();
  document.getElementById('modal-settings').classList.add('open');
}
function closeSettings(){
  setThemeColor(false);
  document.getElementById('modal-settings').classList.remove('open');
  if(canAddAlias())loadAliases();
}

// ── Add account forms ─────────────────────────────────────────────────────────
let _pendingConsumerKey='';
let _editingAccountId=null;
const _addAccountTitles={
  'section-add-ovh':'New OVH account',
  'section-add-ik':'New Infomaniak account',
  'section-add-sl':'New SimpleLogin account',
  'section-add-addy':'New Addy account',
  'section-add-cf':'New Cloudflare account',
  'section-add-haltman':'New Haltman account',
  'section-edit-account':'Account Settings',
};

function showAddForm(formId){
  document.getElementById('section-accounts').style.display='none';
  document.getElementById('section-add-ovh').style.display='none';
  document.getElementById('section-add-ik').style.display='none';
  document.getElementById('section-add-sl').style.display='none';
  document.getElementById('section-add-addy').style.display='none';
  document.getElementById('section-add-cf').style.display='none';
  document.getElementById('section-add-haltman').style.display='none';
  document.getElementById('section-edit-account').style.display='none';
  document.getElementById('auth-url-box').classList.remove('visible');
  document.getElementById('auth-url-actions').style.display='none';
  document.getElementById('auth-message').classList.remove('visible');
  document.getElementById('settings-modal-title').textContent=_addAccountTitles[formId]||'New account';
  document.getElementById('close-settings').style.display='none';
  document.getElementById('back-settings').style.display='';
  document.getElementById('btn-authenticate').style.display='';
  document.getElementById(formId).style.display='flex';
  if(formId!=='section-edit-account')renderSettingsStatus();
}
function hideAddForms(){
  _pendingConsumerKey='';
  document.getElementById('section-add-ovh').style.display='none';
  document.getElementById('section-add-ik').style.display='none';
  document.getElementById('section-add-sl').style.display='none';
  document.getElementById('section-add-addy').style.display='none';
  document.getElementById('section-add-cf').style.display='none';
  document.getElementById('section-add-haltman').style.display='none';
  document.getElementById('section-edit-account').style.display='none';
  document.getElementById('section-device-tokens').style.display='none';
  document.getElementById('section-2fa').style.display='none';
  document.getElementById('section-accounts').style.display='';
  document.getElementById('settings-modal-title').textContent='Settings';
  document.getElementById('close-settings').style.display='';
  document.getElementById('back-settings').style.display='none';
  renderAccountList();
}

// ── Logout + extension device tokens ──────────────────────────────────────────
document.getElementById('btn-logout').addEventListener('click',async()=>{
  try{await fetch(PROXY+'?action=logout',{method:'POST',headers:_writeHeaders()});}catch(e){}
  _redirectLogin();
});
document.getElementById('btn-manage-tokens').addEventListener('click',()=>{
  document.getElementById('section-accounts').style.display='none';
  document.getElementById('section-device-tokens').style.display='flex';
  document.getElementById('settings-modal-title').textContent='Extension tokens';
  document.getElementById('close-settings').style.display='none';
  document.getElementById('back-settings').style.display='';
  document.getElementById('device-token-reveal').style.display='none';
  document.getElementById('device-token-label').value='';
  loadDeviceTokens();
});
document.getElementById('btn-back-tokens').addEventListener('click',hideAddForms);

// ── Two-factor management (TOTP + passkeys) ───────────────────────────────────
function _b64urlToBuf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');const pad=s.length%4;if(pad)s+='='.repeat(4-pad);const bin=atob(s);const b=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);return b.buffer;}
function _bufToB64url(buf){const bytes=new Uint8Array(buf);let s='';for(let i=0;i<bytes.length;i++)s+=String.fromCharCode(bytes[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
document.getElementById('btn-manage-2fa').addEventListener('click',()=>{
  document.getElementById('section-accounts').style.display='none';
  document.getElementById('section-2fa').style.display='flex';
  document.getElementById('settings-modal-title').textContent='Two-factor';
  document.getElementById('close-settings').style.display='none';
  document.getElementById('back-settings').style.display='';
  document.getElementById('totp-setup-area').style.display='none';
  document.getElementById('totp-backup-area').style.display='none';
  load2fa();
});
document.getElementById('btn-back-2fa').addEventListener('click',hideAddForms);
async function load2fa(){
  const statusEl=document.getElementById('totp-status');
  statusEl.textContent='Loading…';
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=auth-methods',{headers:{'Cache-Control':'no-cache'}}));
    const data=await res.json();
    const m=data.methods||{};
    statusEl.textContent='';
    const row=document.createElement('div');row.style.cssText='display:flex;align-items:center;gap:8px';
    const label=document.createElement('span');label.className='status-badge';
    label.innerHTML='<span class="status-dot '+(m.totp?'green':'')+'"></span>'+(m.totp?'Enabled':'Disabled');
    const btn=document.createElement('button');btn.className='btn btn-secondary btn-sm';btn.style.marginLeft='auto';
    btn.textContent=m.totp?'Disable':'Enable';
    btn.onclick=m.totp?disableTotp:startTotpSetup;
    row.append(label,btn);statusEl.append(row);
    // passkeys
    const list=document.getElementById('passkey-list');list.textContent='';
    (data.passkeys||[]).forEach(p=>list.append(_passkeyRow(p)));
    if(!(data.passkeys||[]).length){const e=document.createElement('div');e.className='field-hint-text';e.textContent='No passkeys yet.';list.append(e);}
  }catch(e){statusEl.textContent='Failed to load.';}
}
function _passkeyRow(p){
  const item=document.createElement('div');item.className='account-item';
  const info=document.createElement('div');info.className='account-item-info';
  const name=document.createElement('div');name.className='account-item-name';name.textContent=p.label||'Passkey';
  const sub=document.createElement('div');sub.className='account-item-sub';sub.textContent=new Date((p.created||0)*1000).toLocaleDateString();
  info.append(name,sub);
  const btn=document.createElement('button');btn.className='icon-btn danger';btn.title='Remove';
  btn.innerHTML='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>';
  btn.onclick=async()=>{
    try{
      const res=await fetch(PROXY+'?action=passkeys',{method:'POST',headers:_writeHeaders(),body:JSON.stringify({remove:p.id})});
      const d=await res.json();
      if(!res.ok){showError(d.error||'Failed to remove');return;}
      load2fa();
    }catch(e){showError('Failed to remove passkey');}
  };
  item.append(info,btn);return item;
}
async function startTotpSetup(){
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=totp-setup',{method:'POST',headers:_writeHeaders()}));
    const d=await res.json();
    document.getElementById('totp-secret').textContent=d.secret||'';
    document.getElementById('totp-setup-area').style.display='block';
    document.getElementById('totp-backup-area').style.display='none';
    document.getElementById('totp-code').value='';
  }catch(e){showError('Failed to start TOTP setup');}
}
document.getElementById('btn-totp-confirm').addEventListener('click',async()=>{
  const code=document.getElementById('totp-code').value.trim();
  try{
    const res=await fetch(PROXY+'?action=totp-enable',{method:'POST',headers:_writeHeaders(),body:JSON.stringify({code})});
    const d=await res.json();
    if(!res.ok){showError(d.error||'Invalid code');return;}
    document.getElementById('totp-setup-area').style.display='none';
    const area=document.getElementById('totp-backup-area');area.textContent='';
    const t=document.createElement('div');t.className='field-hint-text';t.textContent='Backup codes (save them, shown once):';area.append(t);
    const grid=document.createElement('div');grid.className='codes';
    (d.backupCodes||[]).forEach(c=>{const s=document.createElement('span');s.textContent=c;grid.append(s);});
    area.append(grid);area.style.display='block';
    load2fa();
  }catch(e){showError('Failed to enable TOTP');}
});
async function disableTotp(){
  try{
    const res=await fetch(PROXY+'?action=totp-disable',{method:'POST',headers:_writeHeaders()});
    const d=await res.json();
    if(!res.ok){showError(d.error||'Failed to disable');return;}
    document.getElementById('totp-setup-area').style.display='none';
    document.getElementById('totp-backup-area').style.display='none';
    load2fa();
  }catch(e){showError('Failed to disable TOTP');}
}
document.getElementById('btn-add-passkey').addEventListener('click',async()=>{
  if(!window.PublicKeyCredential){showError('Passkeys not supported in this browser');return;}
  const label=document.getElementById('passkey-label').value.trim()||'Passkey';
  const btn=document.getElementById('btn-add-passkey');btn.disabled=true;
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=passkey-register-options',{method:'POST',headers:_writeHeaders()}));
    const opt=await res.json();
    opt.challenge=_b64urlToBuf(opt.challenge);
    opt.user.id=_b64urlToBuf(opt.user.id);
    (opt.excludeCredentials||[]).forEach(c=>{c.id=_b64urlToBuf(c.id);});
    const cred=await navigator.credentials.create({publicKey:opt});
    const response={
      id:cred.id,rawId:_bufToB64url(cred.rawId),type:cred.type,
      response:{clientDataJSON:_bufToB64url(cred.response.clientDataJSON),attestationObject:_bufToB64url(cred.response.attestationObject)},
    };
    const vr=await fetch(PROXY+'?action=passkey-register-verify',{method:'POST',headers:_writeHeaders(),body:JSON.stringify({response,label})});
    const vd=await vr.json();
    if(!vr.ok){showError(vd.error||'Registration failed');return;}
    document.getElementById('passkey-label').value='';
    load2fa();
  }catch(e){showError('Passkey registration failed: '+(e.message||e));}
  finally{btn.disabled=false;}
});
// Build the token list with DOM nodes (no innerHTML) — labels are user-supplied.
function _tokenRow(t){
  const item=document.createElement('div');item.className='account-item';
  const info=document.createElement('div');info.className='account-item-info';
  const name=document.createElement('div');name.className='account-item-name';name.textContent=t.label||'Token';
  const sub=document.createElement('div');sub.className='account-item-sub';sub.textContent=new Date((t.created||0)*1000).toLocaleDateString();
  info.append(name,sub);
  const btn=document.createElement('button');btn.className='icon-btn danger revoke-token-btn';btn.title='Revoke';btn.dataset.id=t.id||'';
  btn.innerHTML='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>';
  item.append(info,btn);
  return item;
}
async function loadDeviceTokens(){
  const el=document.getElementById('device-token-list');
  el.textContent='';
  const loading=document.createElement('div');loading.className='field-hint-text';loading.textContent='Loading…';el.append(loading);
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=device-tokens',{headers:{'Cache-Control':'no-cache'}}));
    const data=await res.json();
    const tokens=data.tokens||[];
    el.textContent='';
    if(!tokens.length){const e2=document.createElement('div');e2.className='field-hint-text';e2.textContent='No tokens yet.';el.append(e2);return;}
    tokens.forEach(t=>el.append(_tokenRow(t)));
  }catch(e){el.textContent='';const er=document.createElement('div');er.className='field-error';er.textContent='Failed to load tokens.';el.append(er);}
}
document.getElementById('device-token-list').addEventListener('click',async e=>{
  const btn=e.target.closest('.revoke-token-btn');if(!btn)return;
  try{await fetch(PROXY+'?action=device-tokens',{method:'POST',headers:_writeHeaders(),body:JSON.stringify({revoke:btn.dataset.id})});}catch(_){}
  loadDeviceTokens();
});
document.getElementById('btn-create-token').addEventListener('click',async()=>{
  const label=document.getElementById('device-token-label').value.trim()||'Extension';
  const btn=document.getElementById('btn-create-token');btn.disabled=true;
  try{
    const res=_checkAuth(await fetch(PROXY+'?action=device-tokens',{method:'POST',headers:_writeHeaders(),body:JSON.stringify({label})}));
    const data=await res.json().catch(()=>({}));
    // A refused or failed save used to reveal an empty box, as if it worked.
    if(!res.ok||!data.token)throw new Error(data.error||'HTTP '+res.status);
    const box=document.getElementById('device-token-reveal');
    box.style.display='block';box.textContent=data.token;box.style.cursor='pointer';box.title='Click to copy';
    box.onclick=()=>copyText(data.token,box);
    document.getElementById('device-token-label').value='';
    loadDeviceTokens();
  }catch(e){showError('Failed to create token: '+e.message);}
  finally{btn.disabled=false;}
});

// OVH
document.getElementById('btn-add-ovh-account').addEventListener('click',()=>{
  showAddForm('section-add-ovh');
  document.getElementById('s-ovh-account').value='';
  document.getElementById('s-ovh-app-key').value='';
  document.getElementById('s-ovh-app-secret').value='';
  _pendingConsumerKey='';
  document.getElementById('auth-dot').className='status-dot orange';
  document.getElementById('auth-status-text').textContent='Not authenticated';
});
document.getElementById('btn-cancel-add-ovh').addEventListener('click',hideAddForms);
document.getElementById('btn-save-ovh-account').addEventListener('click',()=>{
  const account=document.getElementById('s-ovh-account').value.trim();
  const ovhAppKey=document.getElementById('s-ovh-app-key').value.trim();
  const ovhAppSecret=document.getElementById('s-ovh-app-secret').value.trim();
  if(!account||!account.includes('@')){showError('Please enter a valid email address');return;}
  if(!_pendingConsumerKey){showError('Please authenticate with OVH first');return;}
  const domain=account.split('@')[1];
  state.accounts.push({id:genId(),provider:'ovh',label:account,account,domain,consumerKey:_pendingConsumerKey,ovhAppKey,ovhAppSecret});
  saveServerState();saveAccountCredentials();hideAddForms();
});

// Infomaniak
document.getElementById('btn-add-ik-account').addEventListener('click',()=>{
  showAddForm('section-add-ik');
  document.getElementById('s-ik-hosting-id').value='';
  document.getElementById('s-ik-account').value='';
  document.getElementById('s-ik-token').value='';
});
document.getElementById('btn-cancel-add-ik').addEventListener('click',hideAddForms);
document.getElementById('btn-save-ik-account').addEventListener('click',()=>{
  const hostingId=document.getElementById('s-ik-hosting-id').value.trim();
  const account=document.getElementById('s-ik-account').value.trim();
  const token=document.getElementById('s-ik-token').value.trim();
  if(!hostingId||!account||!account.includes('@')){showError('Please fill hosting ID and a valid email');return;}
  if(!token){showError('Please enter your Infomaniak API token');return;}
  const domain=account.split('@')[1];
  state.accounts.push({id:genId(),provider:'infomaniak',label:account,account,domain,hostingId,token});
  saveServerState();saveAccountCredentials();hideAddForms();
});

// SimpleLogin
document.getElementById('btn-add-sl-account').addEventListener('click',()=>{
  showAddForm('section-add-sl');
  document.getElementById('s-sl-label').value='';
  document.getElementById('s-sl-token').value='';
});
document.getElementById('btn-cancel-add-sl').addEventListener('click',hideAddForms);
document.getElementById('btn-save-sl-account').addEventListener('click',async()=>{
  const label=document.getElementById('s-sl-label').value.trim()||'SimpleLogin';
  const token=document.getElementById('s-sl-token').value.trim();
  if(!token){showError('Please enter your SimpleLogin API token');return;}
  const btn=document.getElementById('btn-save-sl-account');
  btn.disabled=true;btn.textContent='Verifying…';
  const tempAcc={token};
  try{
    const userInfo=await slCall(tempAcc,'GET','/api/user_info');
    const isPremium=!!(userInfo?.is_premium);
    let mailboxId=1,email='';
    try{
      const mb=await slCall(tempAcc,'GET','/api/mailboxes');
      const def=mb?.mailboxes?.find(m=>m.default);
      if(def){mailboxId=def.id;email=def.email;}
    }catch(_){}
    state.accounts.push({id:genId(),provider:'simplelogin',label,mailboxId,email,isPremium,token});
    saveServerState();saveAccountCredentials();hideAddForms();
  }catch(e){
    showError('SimpleLogin token invalid or unreachable: '+e.message);
  }finally{
    btn.disabled=false;btn.textContent='Save account';
  }
});

// Addy
document.getElementById('btn-add-addy-account').addEventListener('click',()=>{
  showAddForm('section-add-addy');
  document.getElementById('s-addy-label').value='';
  document.getElementById('s-addy-email').value='';
  document.getElementById('s-addy-domain').value='';
  document.getElementById('s-addy-token').value='';
});
document.getElementById('btn-cancel-add-addy').addEventListener('click',hideAddForms);
document.getElementById('btn-save-addy-account').addEventListener('click',async()=>{
  const label=document.getElementById('s-addy-label').value.trim()||'Addy';
  const emailInput=document.getElementById('s-addy-email').value.trim();
  const domainInput=document.getElementById('s-addy-domain').value.trim();
  const token=document.getElementById('s-addy-token').value.trim();
  if(!token){showError('Please enter your Addy API token');return;}
  const btn=document.getElementById('btn-save-addy-account');
  btn.disabled=true;btn.textContent='Verifying…';
  const tempAcc={token};
  try{
    const data=await addyCall(tempAcc,'GET','/api/v1/account-details');
    const info=data?.data?.id?data.data:(data?.data?.[0]??null);
    if(!info)throw new Error('Invalid response from Addy API');
    const finalDomain=domainInput||info.default_alias_domain||'anonaddy.me';
    const sub=info.subscription;
    const endsAt=info.subscription_ends_at;
    const isFree=!sub||sub==='free'||(endsAt&&new Date(endsAt)<new Date());
    let email=emailInput;
    if(!email){
      try{
        const mb=await addyCall(tempAcc,'GET','/api/v1/recipients?page[size]=10');
        const def=(mb?.data||[]).find(r=>r.id===info.default_recipient_id)||mb?.data?.[0];
        if(def)email=def.email;
      }catch(_){}
    }
    state.accounts.push({id:genId(),provider:'addy',label,domain:finalDomain,email,isFree,token});
    saveServerState();saveAccountCredentials();hideAddForms();
  }catch(e){
    showError('Addy error: '+e.message);
  }finally{
    btn.disabled=false;btn.textContent='Save account';
  }
});

// Cloudflare
document.getElementById('btn-add-cf-account').addEventListener('click',()=>{
  showAddForm('section-add-cf');
  document.getElementById('s-cf-zone-id').value='';
  document.getElementById('s-cf-target').value='';
  document.getElementById('s-cf-token').value='';
});
document.getElementById('btn-cancel-add-cf').addEventListener('click',hideAddForms);
document.getElementById('btn-save-cf-account').addEventListener('click',async()=>{
  const zoneId=document.getElementById('s-cf-zone-id').value.trim();
  const targetAddress=document.getElementById('s-cf-target').value.trim();
  const token=document.getElementById('s-cf-token').value.trim();
  if(!zoneId||!targetAddress||!targetAddress.includes('@')){
    showError('Please fill Zone ID and a valid destination email');return;
  }
  if(!token){showError('Please enter your Cloudflare API token');return;}
  const btn=document.getElementById('btn-save-cf-account');
  btn.disabled=true;btn.textContent='Verifying…';
  const tempAcc={token};
  try{
    const data=await cfCall(tempAcc,'GET','/zones/'+zoneId);
    const domain=data?.result?.name;
    if(!domain)throw new Error('Could not determine domain name from zone');
    state.accounts.push({id:genId(),provider:'cloudflare',label:domain,domain,zoneId,targetAddress,token});
    saveServerState();saveAccountCredentials();hideAddForms();
  }catch(e){
    showError('Cloudflare error: '+e.message);
  }finally{
    btn.disabled=false;btn.textContent='Save account';
  }
});

// Haltman
document.getElementById('btn-add-haltman-account').addEventListener('click',async()=>{
  showAddForm('section-add-haltman');
  document.getElementById('s-haltman-token').value='';
  document.getElementById('s-haltman-label').value='';
  const sel=document.getElementById('s-haltman-domain');
  sel.innerHTML='<option value="">Loading…</option>';
  try{
    const domains=await proxyCall('haltman','GET','/api/domains',null,{token:''});
    sel.innerHTML=(Array.isArray(domains)?domains:[]).map(d=>`<option value="${esc(d)}">${esc(d)}</option>`).join('');
  }catch(e){
    sel.innerHTML='<option value="">Could not load domains</option>';
  }
});
document.getElementById('btn-cancel-add-haltman').addEventListener('click',hideAddForms);
document.getElementById('btn-save-haltman-account').addEventListener('click',async()=>{
  const token=document.getElementById('s-haltman-token').value.trim();
  const domain=document.getElementById('s-haltman-domain').value.trim();
  const labelInput=document.getElementById('s-haltman-label').value.trim();
  if(!token){showError('Please enter your Haltman API key');return;}
  if(!domain){showError('Please select a domain');return;}
  const btn=document.getElementById('btn-save-haltman-account');
  btn.disabled=true;btn.textContent='Verifying…';
  const tempAcc={token};
  try{
    await proxyCall('haltman','GET','/api/alias/list?limit=1',null,{token});
    const label=labelInput||domain;
    state.accounts.push({id:genId(),provider:'haltman',label,domain,token});
    saveServerState();saveAccountCredentials();hideAddForms();
  }catch(e){
    showError('Haltman error: '+e.message);
  }finally{
    btn.disabled=false;btn.textContent='Save account';
  }
});

// Account settings (edit)
function openEditAccount(accId){
  const acc=state.accounts.find(a=>a.id===accId);
  if(!acc)return;
  _editingAccountId=accId;
  showAddForm('section-edit-account');
  const isOvh=acc.provider==='ovh';
  const dashUrls={
    simplelogin:'https://app.simplelogin.io/dashboard/api_key',
    addy:'https://app.addy.io/',
    cloudflare:'https://dash.cloudflare.com/',
  };
  document.getElementById('edit-acc-label').value=acc.label||'';
  document.getElementById('edit-acc-token-wrap').style.display=isOvh?'none':'';
  document.getElementById('edit-acc-ovh-wrap').style.display=isOvh?'':'none';
  const tokenInp=document.getElementById('edit-acc-token');
  tokenInp.value=acc.token||'';
  tokenInp.placeholder='API token';
  document.getElementById('edit-acc-ovh-key').value=isOvh?acc.ovhAppKey||'':'';
  document.getElementById('edit-acc-ovh-secret').value=isOvh?acc.ovhAppSecret||'':'';
  if(isOvh){
    _pendingConsumerKey='';
    document.getElementById('btn-edit-acc-authenticate').style.display=acc.consumerKey?'none':'';
    document.getElementById('edit-acc-auth-url-box').textContent='';
    document.getElementById('edit-acc-auth-url-box').classList.remove('visible');
    document.getElementById('edit-acc-auth-url-actions').style.display='none';
    document.getElementById('edit-acc-auth-message').classList.remove('visible');
  }
  const dashUrl=dashUrls[acc.provider]||null;
  const dashLink=document.getElementById('edit-acc-dashboard-link');
  dashLink.href=dashUrl||'#';
  dashLink.style.display=dashUrl?'':'none';
  // Initial status
  const dot=document.getElementById('edit-acc-status-dot');
  const txt=document.getElementById('edit-acc-status-text');
  if(isOvh){
    dot.className='status-dot '+(acc.consumerKey?'green':'orange');
    txt.textContent=acc.consumerKey?'Authenticated':'Not authenticated';
  }else{
    const configured=!!(acc.token||acc._hasToken);
    dot.className='status-dot '+(configured?'green':'orange');
    txt.textContent=configured?'Configured':'Not configured';
  }
}
document.getElementById('btn-cancel-edit-account').addEventListener('click',hideAddForms);
document.getElementById('btn-edit-acc-authenticate').addEventListener('click',async()=>{
  const appKey=document.getElementById('edit-acc-ovh-key').value.trim();
  const appSecret=document.getElementById('edit-acc-ovh-secret').value.trim();
  if(!appKey||!appSecret){showError('Please enter your OVH App Key and App Secret first');return;}
  const btn=document.getElementById('btn-edit-acc-authenticate');
  btn.disabled=true;btn.textContent='Connecting…';
  try{
    const{validationUrl,consumerKey}=await authenticate(appKey,appSecret);
    _pendingConsumerKey=consumerKey;
    const box=document.getElementById('edit-acc-auth-url-box');
    box.textContent=validationUrl;box.classList.add('visible');
    document.getElementById('edit-acc-btn-open-url').href=validationUrl;
    document.getElementById('edit-acc-auth-url-actions').style.display='flex';
    document.getElementById('edit-acc-auth-message').classList.add('visible');
    document.getElementById('edit-acc-status-dot').className='status-dot orange';
    document.getElementById('edit-acc-status-text').textContent='Pending validation…';
  }catch(e){showError('Authentication failed: '+e.message);}
  finally{btn.disabled=false;btn.innerHTML='<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Authenticate with OVH';}
});
document.getElementById('edit-acc-btn-copy-url').addEventListener('click',()=>{
  navigator.clipboard.writeText(document.getElementById('edit-acc-auth-url-box').textContent).catch(()=>{});
  document.getElementById('edit-acc-btn-copy-url').textContent='Copied!';
  setTimeout(()=>document.getElementById('edit-acc-btn-copy-url').textContent='Copy URL',1500);
});
document.getElementById('btn-save-edit-account').addEventListener('click',()=>{
  const acc=state.accounts.find(a=>a.id===_editingAccountId);
  if(!acc)return;
  const isOvh=acc.provider==='ovh';
  const newLabel=document.getElementById('edit-acc-label').value.trim();
  if(newLabel)acc.label=newLabel;
  if(isOvh){
    const k=document.getElementById('edit-acc-ovh-key').value.trim();
    const s=document.getElementById('edit-acc-ovh-secret').value.trim();
    if(k)acc.ovhAppKey=k;
    if(s)acc.ovhAppSecret=s;
    if(_pendingConsumerKey)acc.consumerKey=_pendingConsumerKey;
  }else{
    const t=document.getElementById('edit-acc-token').value.trim();
    if(t)acc.token=t;
  }
  saveServerState();
  saveAccountCredentials();
  hideAddForms();
});
// OVH auth
document.getElementById('btn-authenticate').addEventListener('click',async()=>{
  const appKey=document.getElementById('s-ovh-app-key').value.trim();
  const appSecret=document.getElementById('s-ovh-app-secret').value.trim();
  if(!appKey||!appSecret){showError('Please enter your OVH App Key and App Secret first');return;}
  const btn=document.getElementById('btn-authenticate');btn.disabled=true;btn.textContent='Connecting…';
  try{
    const{validationUrl,consumerKey}=await authenticate(appKey,appSecret);
    _pendingConsumerKey=consumerKey;
    const box=document.getElementById('auth-url-box');box.textContent=validationUrl;box.classList.add('visible');
    document.getElementById('btn-open-url').href=validationUrl;
    document.getElementById('auth-url-actions').style.display='flex';
    document.getElementById('auth-message').classList.add('visible');
    renderSettingsStatus();
  }catch(e){showError('Authentication failed: '+e.message)}
  finally{btn.disabled=false;btn.innerHTML='<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Authenticate with OVH'}
});
document.getElementById('btn-copy-url').addEventListener('click',()=>{
  navigator.clipboard.writeText(document.getElementById('auth-url-box').textContent).catch(()=>{});
  document.getElementById('btn-copy-url').textContent='Copied!';
  setTimeout(()=>document.getElementById('btn-copy-url').textContent='Copy URL',1500);
});



['btn-settings','mob-settings'].forEach(id=>document.getElementById(id)?.addEventListener('click',openSettings));
document.getElementById('close-settings').addEventListener('click',closeSettings);
document.getElementById('back-settings').addEventListener('click',hideAddForms);
let _mousedownInsideModal=false;
document.addEventListener('mousedown',e=>{_mousedownInsideModal=!!e.target.closest('.modal,.confirm-box');});
function _hasSelection(){const s=window.getSelection();return s&&s.toString().length>0;}
function _canCloseOverlay(){return!_hasSelection()&&!_mousedownInsideModal;}
document.getElementById('modal-settings').addEventListener('click',e=>{if(e.target===document.getElementById('modal-settings')&&_canCloseOverlay())closeSettings();});

// ── Random alias generator ────────────────────────────────────────────────────
const _RAND_ADJ=['swift','quiet','brave','bright','clean','crisp','dark','deep','fair','fast',
  'fresh','glad','gold','green','iron','keen','kind','light','mild','neat',
  'noble','plain','prime','pure','quick','rare','rich','safe','sharp','slim',
  'smart','soft','still','strong','sure','tidy','true','vast','warm','wise',
  'amber','azure','bold','calm','coral','dry','dusk','early','easy','elder',
  'epic','even','exact','first','fixed','fleet','fluent','free','full','grand',
  'gray','hard','high','hollow','jade','just','last','lean','lone','low',
  'lunar','lush','magic','main','major','meek','mere','mint','muted','new',
  'next','nice','nimble','north','old','olive','open','oval','opal','pale',
  'polar','proud','red','regal','sage','salt','sandy','silent','solar','solid',
  'spare','spry','stern','tall','tame','thin','tough','trim','ultra','urban',
  'vivid','vocal','wild','winter','wooden','young','zero','zeal','jade','cool'];
const _RAND_NOUN=['ash','bay','brook','cliff','cove','creek','dale','dawn','dew','dune',
  'elm','fern','field','flint','fog','ford','glen','grove','hill','isle',
  'lake','leaf','loch','marsh','mist','moor','peak','pine','pond','reef',
  'ridge','rift','rock','sand','sea','sky','snow','stone','storm','vale',
  'arch','basin','bear','birch','bison','blade','bloom','bolt','bone','branch',
  'cave','cedar','chain','cloud','coal','coast','comet','coral','crane','crest',
  'crown','crystal','dust','eagle','ember','falcon','flame','flare','flash','flint',
  'frost','gale','gem','glacier','grain','hawk','haze','hollow','horizon','ice',
  'jade','jaguar','kelp','kite','lantern','lark','lava','ledge','lichen','light',
  'lion','log','lotus','lynx','maple','marble','marsh','mesa','meteor','moss',
  'moth','mud','nebula','needle','nest','night','oak','orbit','otter','owl',
  'path','pebble','petal','plain','prism','quartz','rain','raven','ray','root',
  'rose','rune','rush','seal','shade','shadow','shell','shore','shrub','silver',
  'smoke','soil','spark','spine','spur','star','steel','stream','summit','swan',
  'thorn','tide','timber','torch','trail','trunk','tundra','vapor','vine','wave',
  'weed','willow','wind','wolf','wood','yarn','yew','zenith','zone','zest'];
function generateAliasName(){
  const adj=_RAND_ADJ[Math.floor(Math.random()*_RAND_ADJ.length)];
  const noun=_RAND_NOUN[Math.floor(Math.random()*_RAND_NOUN.length)];
  const num=Math.floor(Math.random()*900)+100;
  return adj+noun+num;
}

// ── New alias modal ───────────────────────────────────────────────────────────
function openAddAlias(){
  setThemeColor(true);
  state.lastSelectedAccountId=null;
  state.selectedSlSignedSuffix=null;
  state.selectedSlSuffix=null;
  renderAccountSelector();
  document.getElementById('alias-name-input').value='';
  document.getElementById('btn-clear-alias-name').style.display='none';
  document.getElementById('alias-note-input').value='';
  document.getElementById('btn-create-alias').disabled=true;
  const _defAcc=state.accounts.find(a=>a.id===(_getSelectedAccountId()||state.accounts[0]?.id));
  if(_defAcc?.provider==='simplelogin')populateSlSuffixDropdown(_defAcc);
  else{const f=document.getElementById('sl-suffix-field');if(f)f.style.display='none';}
  _updateAliasPreview();
  document.getElementById('modal-add').classList.add('open');
  setTimeout(()=>document.getElementById('alias-name-input').focus(),80);
  // Pre-fetch SL options for any SL account
  state.accounts.filter(a=>a.provider==='simplelogin').forEach(acc=>{
    slGetOptions(acc).then(()=>{populateSlSuffixDropdown(acc); _updateAliasPreview(); }).catch(()=>{});
  });
}
// ── Mobile search bar (under the topbar) ─────────────────────────────────────
const _mobSearchInput=document.getElementById('mob-search-input');
const _mobSearchClear=document.getElementById('mob-search-clear');
_mobSearchInput?.addEventListener('input',e=>{
  state.searchQuery=e.target.value;
  if(_mobSearchClear)_mobSearchClear.style.display=e.target.value?'':'none';
  applyFilter();scheduleRender();
  // Matches are rendered at the top of the list — make sure that is what the
  // user is looking at, whatever they had scrolled to before searching.
  const sc=document.querySelector('.content-scroll');
  if(sc)sc.scrollTop=0;
});
_mobSearchClear?.addEventListener('click',()=>{
  _mobSearchInput.value='';
  _mobSearchClear.style.display='none';
  state.searchQuery='';
  applyFilter();render();
});
['btn-add','mob-add'].forEach(id=>document.getElementById(id)?.addEventListener('click',openAddAlias));
document.getElementById('modal-add').addEventListener('click',e=>{if(e.target===document.getElementById('modal-add')&&_canCloseOverlay()){setThemeColor(false);document.getElementById('modal-add').classList.remove('open');}});
document.getElementById('close-add').addEventListener('click',()=>{setThemeColor(false);document.getElementById('modal-add').classList.remove('open');});


function _updateAliasPreview(overrideAccId){
  const val=document.getElementById('alias-name-input').value;
  const accId=overrideAccId||state.lastSelectedAccountId||_getSelectedAccountId();
  const acc=state.accounts.find(a=>a.id===accId);
  const isSL=acc?.provider==='simplelogin';
  const isAddyFree=acc?.provider==='addy'&&!!acc?.isFree;
  const nameField=document.getElementById('alias-name-field');
  const p=document.getElementById('alias-preview'),b=document.getElementById('btn-create-alias');
  const dupErr=document.getElementById('alias-duplicate-error');
  nameField.style.display='';
  const slSuffixField=document.getElementById('sl-suffix-field');
  if(slSuffixField)slSuffixField.style.display=isSL?'':'none';
  const _pt=t=>{p.innerHTML=`<span>${esc(t)}</span>`;};
  let isDuplicate=false;
  if(isAddyFree){
    nameField.style.display='none';
    _pt('Auto-generated');
    p.classList.add('alias-preview-placeholder');
    if(dupErr)dupErr.style.display='none';
    b.disabled=false;
    return;
  }
  if(isSL){
    const slOpts=state.slSuffixes[accId];
    const ready=!!val;
    const selEl=document.getElementById('sl-suffix-select');
    let suffix=selEl?.value
      ?(slOpts?.suffixes||[]).find(s=>(s.signed_suffix||s['signed-suffix'])===selEl.value)?.suffix||'@simplelogin.io'
      :(state.selectedSlSuffix||slOpts?.suffixes?.[0]?.suffix||'@simplelogin.io');
    _pt((val||'alias')+suffix);
    p.classList.toggle('alias-preview-placeholder',!ready);
    if(dupErr)dupErr.style.display='none';
  }else{
    const domain=acc?.domain||(acc?.account?.includes('@')?acc.account.split('@')[1]:'');
    if(domain){
      const fullAddress=val?val+'@'+domain:'';
      _pt(fullAddress||'alias@'+domain);
      p.classList.toggle('alias-preview-placeholder',!val);
      isDuplicate=!!fullAddress&&state.aliases.some(a=>
        a.accountId===accId&&a.aliasAddress.toLowerCase()===fullAddress.toLowerCase()
      );
      if(dupErr)dupErr.style.display=isDuplicate?'':'none';
    }else{
      _pt('alias@domain.xxx');
      p.classList.add('alias-preview-placeholder');
      if(dupErr)dupErr.style.display='none';
    }
  }
  b.disabled=p.classList.contains('alias-preview-placeholder')||isDuplicate;
  requestAnimationFrame(()=>{
    const span=p.querySelector('span');
    p.classList.toggle('preview-overflow',!!span&&span.scrollWidth>p.clientWidth);
  });
}

document.getElementById('new-alias-account-pills').addEventListener('click',e=>{
  const pill=e.target.closest('.account-pill');if(!pill)return;
  document.querySelectorAll('.account-pill').forEach(p=>p.classList.remove('active'));
  pill.classList.add('active');
  state.lastSelectedAccountId=null;
  state.selectedSlSignedSuffix=null;
  state.selectedSlSuffix=null;
  const acc=state.accounts.find(a=>a.id===pill.dataset.accountId);
  if(acc?.provider==='simplelogin')populateSlSuffixDropdown(acc);
  else{const f=document.getElementById('sl-suffix-field');if(f)f.style.display='none';}
  _updateAliasPreview();
});

document.getElementById('sl-suffix-select').addEventListener('change',function(){
  const accId=state.lastSelectedAccountId||_getSelectedAccountId();
  const acc=state.accounts.find(a=>a.id===accId);
  if(!acc)return;
  const opts=state.slSuffixes[accId];
  const chosen=(opts?.suffixes||[]).find(s=>(s.signed_suffix||s['signed-suffix'])===this.value);
  state.selectedSlSuffix=chosen?.suffix||null;
  state.selectedSlSignedSuffix=chosen?.signed_suffix||chosen?.['signed-suffix']||null;
  _updateAliasPreview();
});

document.getElementById('alias-name-input').addEventListener('input',e=>{
  const raw=e.target.value,filtered=raw.replace(/[^a-zA-Z0-9_]/g,'');
  if(filtered!==raw)e.target.value=filtered;
  document.getElementById('btn-clear-alias-name').style.display=e.target.value?'':'none';
  _updateAliasPreview(state.lastSelectedAccountId||undefined);
});
document.getElementById('alias-name-input').addEventListener('keydown',e=>{
  if(e.key==='Enter'&&!document.getElementById('btn-create-alias').disabled)document.getElementById('btn-create-alias').click();
});
document.getElementById('btn-clear-alias-name').addEventListener('click',()=>{
  const inp=document.getElementById('alias-name-input');
  inp.value='';
  document.getElementById('btn-clear-alias-name').style.display='none';
  _updateAliasPreview();
  inp.focus();
});
document.getElementById('btn-create-alias').addEventListener('click',async()=>{
  const name=document.getElementById('alias-name-input').value.trim();
  const accountId=_getSelectedAccountId();
  const note=document.getElementById('alias-note-input').value.trim();
  document.getElementById('modal-add').classList.remove('open');
  try{
    const newAlias=await createAlias(name,accountId,note);
    if(newAlias?.aliasAddress){
      copyText(newAlias.aliasAddress);
      showCreatedAliasPill(newAlias.aliasAddress);
      setTimeout(()=>scrollToAndHighlightAlias(newAlias.aliasAddress),80);
    }
    hideError();
  }catch(e){showError('Failed to create alias: '+e.message)}
});

// ── Scroll + double-tap guard (mobile) ───────────────────────────────────────
let _isScrolling=false,_scrollTimer=null;
let _lastTapTime=0;
document.querySelector('.content-scroll')?.addEventListener('scroll',()=>{
  _isScrolling=true;
  clearTimeout(_scrollTimer);
  _scrollTimer=setTimeout(()=>{_isScrolling=false;},150);
},{passive:true});

// ── Alias list clicks ─────────────────────────────────────────────────────────
document.getElementById('alias-list').addEventListener('click',async e=>{
  if(_isScrolling)return;
  const now=Date.now();
  if(now-_lastTapTime<350){return;}
  _lastTapTime=now;
  const card=e.target.closest('.alias-card');if(!card)return;
  // Address + account, not id: a disabled OVH/IK/Haltman entry written without
  // an id would never match, and IK ids repeat across accounts.
  const accountId=card.dataset.account,address=card.dataset.address;
  const shown=state.aliases.find(a=>a.aliasAddress===address&&a.accountId===accountId);if(!shown)return;
  if(e.target.closest('.copy-btn')){copyText(shown.aliasAddress,card);return;}
  if(!e.target.closest('.delete-btn,.edit-note-btn,.contacts-btn,.disable-btn,.enable-btn'))return;
  e.stopPropagation();
  // Everything else acts on the provider, so wait for this account's fresh list
  // and use that copy: the cached one can be out of date (an OVH alias
  // re-enabled from a popup comes back under a new id), and before
  // loadServerState() its account has no OVH consumer key.
  // One click per card while it waits: a second one would queue and fire too,
  // and two SimpleLogin toggles cancel out. The dimmed card says it is coming.
  const key=accountId+'|'+address;
  if(_cardWaiting.has(key))return;
  _cardWaiting.add(key);card.style.opacity='.5';
  try{await _listsStarted;await _accountFetch[accountId];}
  finally{_cardWaiting.delete(key);card.style.opacity='';}
  const alias=state.aliases.find(a=>a.aliasAddress===address&&a.accountId===accountId);if(!alias)return;
  if(e.target.closest('.delete-btn')){showConfirm(alias);return;}
  if(e.target.closest('.edit-note-btn')){openEditNote(alias);return;}
  if(e.target.closest('.contacts-btn')){openContactsModal(alias);return;}
  if(e.target.closest('.disable-btn')){
    disableAlias(alias).catch(e=>showError('Failed to disable: '+e.message));return;}
  if(e.target.closest('.enable-btn')){
    enableAlias(alias).catch(e=>showError('Failed to re-enable: '+e.message));return;}
});

// ── SL Contacts modal ────────────────────────────────────────────────────────
let _contactsAlias=null;

async function openContactsModal(alias){
  setThemeColor(true);
  _contactsAlias=alias;
  const labelEl=document.getElementById('contacts-alias-address');
  labelEl.textContent=alias.aliasAddress;
  labelEl.className='field-preview contacts-alias-label'+(alias.provider==='addy'?' contacts-alias-label-addy':'');
  document.getElementById('contacts-new-email').value='';
  document.getElementById('contacts-error').style.display='none';
  document.getElementById('btn-create-contact').disabled=false;
  document.getElementById('modal-sl-contacts').classList.add('open');
  if(alias.provider==='addy'){
    _renderContactsList(state.addyContacts[alias.id]||[]);
  }else{
    _renderContactsLoading();
    try{
      const contacts=await slFetchContacts(alias);
      _renderContactsList(contacts);
    }catch(e){
      _renderContactsError(e.message);
    }
  }
}

function closeContactsModal(){
  setThemeColor(false);
  _contactsAlias=null;
  document.getElementById('modal-sl-contacts').classList.remove('open');
}

function _renderContactsLoading(){
  document.getElementById('contacts-list').innerHTML='<div class="contacts-loading"><div class="spinner"></div></div>';
}

function _renderContactsError(msg){
  document.getElementById('contacts-list').innerHTML=`<div class="contacts-empty">Error: ${esc(msg)}</div>`;
}

function _renderContactsList(contacts){
  const el=document.getElementById('contacts-list');
  const isAddy=_contactsAlias?.provider==='addy';
  if(!contacts.length){
    el.innerHTML='<div class="contacts-empty">No contacts yet. Create one to get a reverse alias.</div>';
    return;
  }
  el.innerHTML=contacts.map(c=>{
    let reverse,email,blocked=false,contactId;
    if(isAddy){
      email=c.email;reverse=c.reverse;contactId=c.email;
    }else{
      const raw=c.reverse_alias||'';
      const match=raw.match(/<([^>]+)>/);
      reverse=match?match[1]:raw;
      email=c.contact;blocked=!!c.block_forward;contactId=String(c.id);
    }
    return`<div class="contact-item${blocked?' contact-blocked':''}" data-contact-id="${esc(contactId)}">
      <div class="contact-info">
        <div class="contact-email">${esc(email)}</div>
        <div class="contact-reverse">${esc(reverse)}</div>
      </div>
      <div class="contact-actions">
        ${isAddy?`
        <button class="icon-btn delete-contact-btn" data-contact-email="${esc(email)}" title="Delete contact">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <polyline points="3 6 5 6 21 6"/>
            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>
          </svg>
        </button>`:`
        <button class="icon-btn block-contact-btn${blocked?' blocked-active':''}" data-contact-id="${esc(contactId)}" title="${blocked?'Unblock sender':'Block sender'}">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
          </svg>
        </button>`}
        <button class="icon-btn copy-reverse-btn" data-reverse="${esc(reverse)}" title="Copy reverse alias">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
        </button>
      </div>
    </div>`;
  }).join('');
}

document.getElementById('modal-sl-contacts').addEventListener('click',e=>{
  if(e.target===document.getElementById('modal-sl-contacts')&&_canCloseOverlay())closeContactsModal();
  const copyBtn=e.target.closest('.copy-reverse-btn');
  if(copyBtn){const rev=copyBtn.dataset.reverse;if(rev)copyText(rev,copyBtn);}
  const deleteBtn=e.target.closest('.delete-contact-btn');
  if(deleteBtn&&_contactsAlias?.provider==='addy'){
    const email=deleteBtn.dataset.contactEmail;
    if(!email||!_contactsAlias)return;
    const list=state.addyContacts[_contactsAlias.id]||[];
    state.addyContacts[_contactsAlias.id]=list.filter(c=>c.email!==email);
    saveAddyContacts(_contactsAlias.id);
    _renderContactsList(state.addyContacts[_contactsAlias.id]);
  }
  const blockBtn=e.target.closest('.block-contact-btn');
  if(blockBtn){
    const id=blockBtn.dataset.contactId;
    if(!id)return;
    blockBtn.disabled=true;
    slToggleContact(id).then(blocked=>{
      const item=document.querySelector(`.contact-item[data-contact-id="${CSS.escape(id)}"]`);
      if(item){
        item.classList.toggle('contact-blocked',blocked);
        blockBtn.classList.toggle('blocked-active',blocked);
        blockBtn.title=blocked?'Unblock sender':'Block sender';
      }
    }).catch(e=>showError('Failed to toggle block: '+e.message))
    .finally(()=>{blockBtn.disabled=false;});
  }
});
document.getElementById('close-sl-contacts').addEventListener('click',closeContactsModal);
document.getElementById('btn-create-contact').addEventListener('click',async()=>{
  const email=document.getElementById('contacts-new-email').value.trim();
  const errEl=document.getElementById('contacts-error');
  if(!email||!email.includes('@')){errEl.textContent='Please enter a valid email address.';errEl.style.display='';return;}
  if(!_contactsAlias)return;
  const btn=document.getElementById('btn-create-contact');
  btn.disabled=true;btn.textContent='Creating…';
  errEl.style.display='none';
  if(_contactsAlias.provider==='addy'){
    try{
      if(!state.addyContacts[_contactsAlias.id])state.addyContacts[_contactsAlias.id]=[];
      if(state.addyContacts[_contactsAlias.id].find(c=>c.email===email)){
        errEl.textContent='This contact already exists.';errEl.style.display='';return;
      }
      const reverse=addyBuildReverseAddress(_contactsAlias.aliasAddress,email);
      state.addyContacts[_contactsAlias.id].push({email,reverse});
      await saveAddyContacts(_contactsAlias.id);
      document.getElementById('contacts-new-email').value='';
      _renderContactsList(state.addyContacts[_contactsAlias.id]);
      copyText(reverse);
    }catch(e){errEl.textContent=e.message;errEl.style.display='';}
    finally{btn.disabled=false;btn.textContent='Create reverse alias';}
  }else{
    try{
      await slCreateContact(_contactsAlias,email);
      document.getElementById('contacts-new-email').value='';
      const contacts=await slFetchContacts(_contactsAlias);
      _renderContactsList(contacts);
    }catch(e){errEl.textContent=e.message;errEl.style.display='';}
    finally{btn.disabled=false;btn.textContent='Create reverse alias';}
  }
});

// ── Edit Note modal ───────────────────────────────────────────────────────────
let _editNoteAlias=null;
function openEditNote(alias){
  setThemeColor(true);
  _editNoteAlias=alias;
  document.getElementById('edit-note-alias-address').textContent=alias.aliasAddress;
  document.getElementById('edit-note-input').value=state.notes[alias.aliasAddress]||'';
  document.getElementById('modal-edit-note').classList.add('open');
  setTimeout(()=>document.getElementById('edit-note-input').focus(),80);
}
function closeEditNote(){
  setThemeColor(false);
  _editNoteAlias=null;
  document.getElementById('modal-edit-note').classList.remove('open');
}
document.getElementById('close-edit-note').addEventListener('click',closeEditNote);
document.getElementById('btn-cancel-edit-note').addEventListener('click',closeEditNote);
document.getElementById('modal-edit-note').addEventListener('click',e=>{if(e.target===document.getElementById('modal-edit-note')&&_canCloseOverlay())closeEditNote();});
document.getElementById('btn-save-note').addEventListener('click',async()=>{
  if(!_editNoteAlias)return;
  const note=document.getElementById('edit-note-input').value.trim();
  const addr=_editNoteAlias.aliasAddress;
  if(note)state.notes[addr]=note;
  else delete state.notes[addr];
  // SL/Addy hold the note, and the next refresh reads it back from them: a
  // failed sync must be visible, or the edit silently reverts.
  const syncFail=e=>showError('Note not saved on the provider: '+e.message);
  if(_editNoteAlias.provider==='simplelogin')
    slUpdateNote(_editNoteAlias,note).catch(syncFail);
  else if(_editNoteAlias.provider==='addy')
    addyUpdateNote(_editNoteAlias,note).catch(syncFail);
  closeEditNote();
  applyFilter();render();
  await saveNotes({[addr]:note||null});
});

// ── Confirm delete ────────────────────────────────────────────────────────────
function showConfirm(alias){
  setThemeColor(true);
  state.pendingDeleteAlias=alias;
  document.getElementById('confirm-alias-name').textContent=alias.aliasAddress;
  document.getElementById('confirm-overlay').classList.add('open');
}
document.getElementById('confirm-cancel').addEventListener('click',()=>{setThemeColor(false);state.pendingDeleteAlias=null;document.getElementById('confirm-overlay').classList.remove('open');});
document.getElementById('confirm-delete').addEventListener('click',async()=>{
  setThemeColor(false);
  const alias=state.pendingDeleteAlias;state.pendingDeleteAlias=null;document.getElementById('confirm-overlay').classList.remove('open');
  if(!alias)return;
  try{await deleteAlias(alias);hideError()}catch(e){showError('Failed to delete: '+e.message)}
});
document.getElementById('confirm-overlay').addEventListener('click',e=>{
  if(e.target===document.getElementById('confirm-overlay')&&_canCloseOverlay()){setThemeColor(false);state.pendingDeleteAlias=null;document.getElementById('confirm-overlay').classList.remove('open');}
});

// ── Refresh ───────────────────────────────────────────────────────────────────
['btn-refresh','mob-refresh'].forEach(id=>document.getElementById(id)?.addEventListener('click',()=>{if(canAddAlias())loadAliases(true);}));

// ── Search ────────────────────────────────────────────────────────────────────
document.getElementById('search-clear').addEventListener('click',()=>{
  const inp=document.getElementById('search-input');
  inp.value='';
  document.getElementById('search-clear').style.display='none';
  state.searchQuery='';
  applyFilter();render();
  inp.focus();
});
document.getElementById('search-input').addEventListener('input',e=>{
  state.searchQuery=e.target.value;document.getElementById('search-clear').style.display=e.target.value?'':'none';applyFilter();scheduleRender();
});

// ── Sort menu ─────────────────────────────────────────────────────────────────
// One menu, two triggers: dropdown under the topbar on desktop, bottom sheet on
// mobile. The layout split is CSS-only; this just opens, closes and applies.
const _sortOverlay=document.getElementById('sort-overlay');
function renderSortMenu(){
  document.getElementById('sort-options').innerHTML=Object.keys(SORTS).map(k=>
    `<button class="sort-option${k===state.sortKey?' sort-option-active':''}" data-sort="${esc(k)}">
      <span>${esc(SORTS[k].label)}</span>
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><polyline points="20 6 9 17 4 12"/></svg>
    </button>`).join('');
  const off=state.sortKey!==SORT_DEFAULT;
  document.getElementById('btn-sort')?.classList.toggle('active',off);
  document.getElementById('mob-sort')?.classList.toggle('active',off);
}
function closeSortMenu(){setThemeColor(false);_sortOverlay.classList.remove('open');}
['btn-sort','mob-sort'].forEach(id=>document.getElementById(id)?.addEventListener('click',()=>{
  if(_sortOverlay.classList.contains('open')){closeSortMenu();return;}
  renderSortMenu();setThemeColor(true);_sortOverlay.classList.add('open');
}));
_sortOverlay.addEventListener('click',e=>{
  if(e.target===_sortOverlay){closeSortMenu();return;}
  const opt=e.target.closest('.sort-option');
  if(!opt)return;
  state.sortKey=SORTS[opt.dataset.sort]?opt.dataset.sort:SORT_DEFAULT;
  try{localStorage.setItem(SORT_LS_KEY,state.sortKey);}catch{}
  sortAliases();applyFilter();closeSortMenu();render();
  // The order changed under the user — put them back at the top of the list.
  const sc=document.querySelector('.content-scroll');if(sc)sc.scrollTop=0;
});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&_sortOverlay.classList.contains('open'))closeSortMenu();});
renderSortMenu();

// ── Init ──────────────────────────────────────────────────────────────────────
// Enable :active states on iOS Safari (requires at least one touchstart listener on document)
document.addEventListener('touchstart',()=>{},{passive:true});

// Settings footer: the ?v= of the app.js that is actually running, so a stale
// deploy or a cached copy shows up at a glance.
document.getElementById('app-version').textContent='Aliaser v'+(new URL(document.currentScript.src).searchParams.get('v')||'?');

// Paint instantly: show the last cached alias list if we have one (stale-while-
// revalidate), otherwise the loading spinner. Avoids a blank page on slow/offline
// connections — matters most in PWA/mobile. The live fetch replaces it below.
const _hadCache=loadCachedAliases();
state.isLoading=!_hadCache;
render();
// CSRF token first (also detects an expired session → bounce to login), then data.
loadCsrf().then(()=>Promise.all([loadServerState(),loadNotes(),loadCredentials(),loadAddyContacts()])).then(async()=>{
  mergeCredentialsIntoAccounts();
  if(canAddAlias()){
    render();
    await loadAliases();
  }else{
    state.aliases=[];
    applyFilter();
    state.isLoading=false;
    render();
    clearCachedAliases();
  }
}).catch(()=>{state.isLoading=false;render();})
  .finally(()=>_markListsStarted()); // no refresh coming: never leave a card click waiting
