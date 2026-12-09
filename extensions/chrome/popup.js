'use strict';

// ── Popup state ────────────────────────────────────────────────────────────────
const ps = {
  accounts:          [],
  aliases:           [],
  filtered:          [],
  notes:             {},
  zimbraPlatformIds: {},   // { accountId: platformId }
  zimbraAccountIds:  {},   // { accountId: zimbraAccountId } — in-memory only
  disabledAliases:   [],
  slOptions:         {},   // { accountId: {suffixes, prefixSuggestion, mailboxId} }
  selectedSuffix:    {},   // { accountId: {suffix, signed_suffix} }
  addyContacts:      {},   // { aliasId: [{email, reverse}] } — server-side cache, no Addy API
  searchQuery:       '',
  sortKey:           'name-asc',
  aliasSeen:         {},   // { "accountId|aliasAddress": epoch ms } — shared with the dashboard
  hiddenAliases:     {},   // { "accountId|aliasAddress": epoch ms } — SL aliases deleted: paused, not shown
  failedAccounts:    new Set(),   // accountIds whose last fetch failed — their aliases are the cached copy
  selectedAccountId: null,
  currentTabHost:    '',
};

// Read dynamically so it picks up the URL set by config.js after first-time setup
function getProxy() { return window.ALIASER_PROXY_URL || './proxy.php'; }
function getDeviceToken() { return window.ALIASER_DEVICE_TOKEN || ''; }
// Inject the device token so the server's auth gate accepts extension requests.
function authHeaders(extra) {
  const h = Object.assign({}, extra || {});
  const t = getDeviceToken();
  if (t) h['X-Aliaser-Auth'] = t;
  return h;
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function genId() { return Date.now().toString(36) + Math.random().toString(36).slice(2); }
function esc(s)  { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
// Parse-then-adopt instead of innerHTML. Every interpolation already goes
// through esc(), so this is about keeping the two extensions identical (and
// about not tripping store reviews that flag innerHTML on sight).
function setHTML(el, html) {
  const doc = new DOMParser().parseFromString(`<!DOCTYPE html><body>${html}`, 'text/html');
  el.replaceChildren(...Array.from(doc.body.childNodes));
}

let _toastTimer = null;
function showToast(text, duration = 1600) {
  const t = document.getElementById('copy-toast-global');
  document.getElementById('copy-toast-text').textContent = text;
  t.classList.remove('anchored');
  t.classList.add('show');
  clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => t.classList.remove('show'), duration);
}

function showError(msg) {
  document.getElementById('error-text').textContent = msg;
  document.getElementById('error-banner').classList.add('visible');
  setTimeout(() => document.getElementById('error-banner').classList.remove('visible'), 5000);
}

function accForAlias(alias) {
  return ps.accounts.find(a => a.id === alias.accountId) || {};
}

const _RAND_ADJ = [
  'amber','arctic','azure','bold','brave','bright','calm','cedar','clear','cool',
  'crisp','dawn','deep','dry','dusk','fast','firm','fleet','fresh','frost',
  'gentle','golden','grand','green','hard','hardy','high','hollow','jade','keen',
  'lean','light','lofty','lone','loud','low','mild','misty','noble','north',
];
const _RAND_NOUN = [
  'ash','bark','bay','birch','blaze','bloom','bog','branch','brook','canyon',
  'cave','cliff','cloud','coast','coral','creek','dale','delta','dew','dune',
  'fern','field','fjord','flame','fog','forest','gale','glen','grove','gulf',
  'hail','heath','hill','hollow','ice','island','ivy','jungle','lake','leaf',
];
function generateAliasName() {
  const adj  = _RAND_ADJ[Math.floor(Math.random() * _RAND_ADJ.length)];
  const noun = _RAND_NOUN[Math.floor(Math.random() * _RAND_NOUN.length)];
  const num  = Math.floor(Math.random() * 900) + 100;
  return adj + noun + num;
}

// ── Proxy call ────────────────────────────────────────────────────────────────
// Each provider words its errors its own way, quota messages included: OVH and
// Addy `message`, SimpleLogin and Haltman `error` (a string), Infomaniak
// `error:{code,description,errors[]}`, Cloudflare `errors[]`, and Addy's hourly
// limit is a plain-text body. An HTML page (a 429 from a rate limiter) says nothing.
function providerErrorText(d) {
  if (typeof d === 'string') return /^\s*</.test(d) ? '' : d.trim().slice(0, 300);
  const e = d?.error;
  if (e && typeof e === 'object') return e.errors?.[0]?.description || e.description || e.code || '';
  return d?.message || e || d?.errors?.[0]?.message || '';
}
async function pc(provider, method, path, body = null, extra = {}, retries = 2) {
  const payload = { provider, method, path, ...extra };
  if (body !== null && body !== undefined) payload.body = body;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res  = await fetch(getProxy(), { method: 'POST', headers: authHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify(payload) });
      if (res.status === 401) throw new Error('Not authorized — set a device token in Options.');
      const text = await res.text();
      let data; try { data = JSON.parse(text); } catch { data = text || null; }
      if (!res.ok) { const m = providerErrorText(data); throw new Error(m ? m + ' (HTTP ' + res.status + ')' : 'HTTP ' + res.status); }
      return data;
    } catch (e) {
      const isNet = e instanceof TypeError || e.message === 'Failed to fetch' || e.message.includes('NetworkError');
      // Only retry reads. A network error means the request may well have
      // reached the provider, so replaying a DELETE hits OVH's "not in READY
      // status" 409 and replaying a POST creates a second alias.
      if (isNet && attempt < retries && method === 'GET') { await new Promise(r => setTimeout(r, 500 * (attempt + 1))); continue; }
      throw e;
    }
  }
}

// ── Load / save state ─────────────────────────────────────────────────────────
// Uses plain fetch (no Cache-Control headers) to avoid CORS preflight from the extension.
async function loadPopupState() {
  const proxy = getProxy();
  const safeFetch = (url) =>
    fetch(url, { headers: authHeaders() }).then(r => {
      if (r.status === 401) throw new Error('Not authorized — set a device token in Options.');
      // Without this a 5xx body parses as JSON and the popup reports
      // "No accounts configured" instead of surfacing the server error.
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  // Notes and contacts are decoration; a failure must not blank the popup, and
  // keeps what the cache painted (writes are patches, so nothing gets wiped).
  const [sd, nd, ad] = await Promise.all([
    safeFetch(proxy + '?action=state'),
    safeFetch(proxy + '?action=notes').catch(() => null),
    safeFetch(proxy + '?action=addy-contacts').catch(() => null),
  ]);

  ps.accounts          = sd.accounts || [];
  if (nd && typeof nd === 'object' && !Array.isArray(nd)) ps.notes = nd;
  ps.zimbraPlatformIds = sd.zimbraPlatformIds || {};
  ps.disabledAliases   = sd.disabledAliases || [];
  ps.aliasSeen         = (sd.aliasSeen && typeof sd.aliasSeen === 'object' && !Array.isArray(sd.aliasSeen)) ? sd.aliasSeen : {};
  ps.hiddenAliases     = (sd.hiddenAliases && typeof sd.hiddenAliases === 'object' && !Array.isArray(sd.hiddenAliases)) ? sd.hiddenAliases : {};
  if (ad && typeof ad === 'object' && !Array.isArray(ad)) ps.addyContacts = ad;

  (sd.consumerKeys || []).forEach(({ id, key }) => {
    const acc = ps.accounts.find(a => a.id === id);
    if (acc) acc.consumerKey = key;
  });
}

// Every write to the shared JSON stores sends only what changed, to a
// ?action=<store>-patch route the server applies to the file as it is now
// (applyStatePatch() / patchMap() in proxy.php). A whole-file POST from here
// erased what the dashboard had saved since this popup opened (an account, a
// note, a disabled alias), and after a failed notes load it wiped notes.json.
// A server older than these routes answers 400 and writes nothing.
async function postStore(store, patch, what) {
  try {
    const res = await fetch(getProxy() + '?action=' + store + '-patch', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(patch),
    });
    if (!res.ok) throw await storeError(res);
    return true;
  } catch (e) {
    console.error('Failed to save ' + what + ':', e);
    showError(what[0].toUpperCase() + what.slice(1) + ' not saved: ' + e.message);
    return false;
  }
}

// An Aliaser server older than the -patch routes hands them to the provider
// proxy, which answers 400 "Invalid request fields" (or "Invalid JSON input"
// for the empty probe body): say what to do about it. A current server's own
// refusal reads "Invalid patch".
async function storeError(res) {
  const body = await res.json().catch(() => null);
  return new Error(res.status === 400 && ['Invalid request fields', 'Invalid JSON input'].includes(body?.error)
    ? 'the Aliaser server is older than this extension, redeploy it'
    : 'HTTP ' + res.status);
}

// Disabling an OVH/IK/Haltman alias deletes it at the provider and keeps it
// only as a state.json entry: on a server that cannot record that entry, the
// alias would be gone for good. Asked once per popup: an empty patch is a no-op
// on a current server and a 400 on an older one. A failure is not cached.
let _patchRoutes = null;
function checkPatchRoutes() {
  return _patchRoutes ??= fetch(getProxy() + '?action=state-patch', {
    method: 'POST', headers: authHeaders({ 'Content-Type': 'application/json' }), body: '{}',
  }).then(async res => { if (!res.ok) throw await storeError(res); })
    .catch(e => { _patchRoutes = null; throw e; });
}

// {address: text, or null to delete}
const saveNotes = patch => postStore('notes', patch, 'note');

// Addy has no contacts API — reverse addresses are derived locally and cached
// server-side in json/addy-contacts.json, exactly as the dashboard does it.
// One alias's list per call, null once empty.
function saveAddyContacts(aliasId) {
  const list = ps.addyContacts[aliasId];
  return postStore('addy-contacts', { [aliasId]: list && list.length ? list : null }, 'contacts');
}

function addyBuildReverseAddress(aliasEmail, recipientEmail) {
  const at = aliasEmail.indexOf('@');
  const aliasLocal = aliasEmail.slice(0, at), aliasDomain = aliasEmail.slice(at + 1);
  const rat = recipientEmail.indexOf('@');
  const recLocal = recipientEmail.slice(0, rat), recDomain = recipientEmail.slice(rat + 1);
  return `${aliasLocal}+${recLocal}=${recDomain}@${aliasDomain}`;
}

// state.json: the popup never sends accounts (the dashboard manages them), only
// ops on disabled aliases, dates, platform ids and the two account flags.
const patchState = patch => postStore('state', patch, 'state');

// First sightings recorded by stampSeen(), one patch per refresh. Put back on
// failure so the next flush retries them.
async function saveSeen() {
  const seen = _seenNew;
  if (!Object.keys(seen).length) return;
  _seenNew = {};
  if (!await patchState({ seen })) _seenNew = { ...seen, ..._seenNew };
}

// ── OVH ───────────────────────────────────────────────────────────────────────
async function ovhCall(acc, method, path, body = null) {
  const useV2 = !path.startsWith('/auth/');
  const consumerKey = acc?.consumerKey || '';
  try {
    return await pc('ovh', method, path, body, { consumerKey, useV2, accountId: acc?.id || '', appKey: acc?.ovhAppKey || '', appSecret: acc?.ovhAppSecret || '' });
  } catch (e) {
    if (e.message && (e.message.includes('NOT_GRANTED') || e.message.includes('INVALID_CREDENTIAL') || e.message.includes('not been granted'))) {
      if (acc) { acc.consumerKey = ''; await patchState({ consumerKeyUnset: [acc.id] }); }
      throw new Error('OVH session expired — please re-authenticate in Settings.');
    }
    throw e;
  }
}

async function getZimbraPlatform(acc) {
  if (ps.zimbraPlatformIds[acc.id]) return ps.zimbraPlatformIds[acc.id];
  const raw = await ovhCall(acc, 'GET', '/zimbra/platform');
  const p   = Array.isArray(raw) ? raw : (raw?.items || []);
  if (!p[0]?.id) throw new Error('No Zimbra platform found');
  ps.zimbraPlatformIds[acc.id] = p[0].id;
  await patchState({ zimbraPlatformIds: { [acc.id]: p[0].id } });
  return ps.zimbraPlatformIds[acc.id];
}

async function ovhGetZimbraAccountId(acc, pid) {
  if (ps.zimbraAccountIds[acc.id]) return ps.zimbraAccountIds[acc.id];
  const fa = acc.account.includes('@') ? acc.account : acc.account + '@' + acc.domain;
  const raw = await ovhCall(acc, 'GET', '/zimbra/platform/' + pid + '/account');
  const accounts = Array.isArray(raw) ? raw : (raw?.items || []);
  const ao = accounts.find(a => a.currentState?.email === fa);
  if (!ao?.id) throw new Error('Zimbra account not found for: ' + fa);
  ps.zimbraAccountIds[acc.id] = ao.id;
  return ao.id;
}

async function getAnyWorkingZimbraPlatform() {
  const cached = Object.values(ps.zimbraPlatformIds);
  if (cached.length) return cached[0];
  const firstOvh = ps.accounts.find(a => a.provider === 'ovh' && a.consumerKey);
  if (!firstOvh) throw new Error('No authenticated OVH account');
  return getZimbraPlatform(firstOvh);
}

async function ovhFetchForAccount(acc) {
  let pid;
  try { pid = await getZimbraPlatform(acc); }
  catch { try { pid = await getAnyWorkingZimbraPlatform(); } catch (e) { throw new Error('Cannot reach Zimbra platform for ' + acc.label + ': ' + e.message); } }
  const zid = await ovhGetZimbraAccountId(acc, pid);
  const fa  = acc.account.includes('@') ? acc.account : acc.account + '@' + acc.domain;
  const raw = await ovhCall(acc, 'GET', '/zimbra/platform/' + pid + '/alias');
  const data = Array.isArray(raw) ? raw : (raw?.items || []);
  return data
    .map(o => {
      const id = o.id, ae = o.currentState?.alias?.name;
      if (!id || !ae) return null;
      return { id, aliasAddress: ae, targetAddress: fa, provider: 'ovh', accountId: acc.id, accountLabel: acc.label,
        _targetId: o.currentState?.alias?.targetAccountId || o.targetAccountId || '' };
    })
    .filter(Boolean)
    .filter(a => a._targetId ? a._targetId === zid : a.aliasAddress.endsWith('@' + acc.domain))
    .map(({ _targetId: _, ...rest }) => rest);
}

async function ovhCreateAlias(acc, aliasName) {
  let pid;
  try { pid = await getZimbraPlatform(acc); } catch { pid = await getAnyWorkingZimbraPlatform(); }
  const zid = await ovhGetZimbraAccountId(acc, pid);
  const fa  = acc.account.includes('@') ? acc.account : acc.account + '@' + acc.domain;
  const fl  = aliasName.includes('@') ? aliasName : aliasName + '@' + acc.domain;
  const resp = await ovhCall(acc, 'POST', '/zimbra/platform/' + pid + '/alias', { targetSpec: { alias: fl, targetId: zid } });
  return { id: resp?.id || genId(), aliasAddress: fl, targetAddress: fa, provider: 'ovh', accountId: acc.id, accountLabel: acc.label };
}

async function ovhDeleteAlias(alias, acc) {
  const pid = await getZimbraPlatform(acc);
  await ovhCall(acc, 'DELETE', '/zimbra/platform/' + pid + '/alias/' + alias.id);
}

// ── Infomaniak ────────────────────────────────────────────────────────────────
async function ikCall(acc, method, path, body = null) {
  return pc('infomaniak', method, path, body, { accountId: acc?.id || '', token: acc?.token || '' });
}

async function ikFetchForAccount(acc) {
  const mailbox = acc.account.includes('@') ? acc.account.split('@')[0] : acc.account;
  const domain  = acc.account.includes('@') ? acc.account.split('@')[1] : acc.domain;
  const fa      = mailbox + '@' + domain;
  const data    = await ikCall(acc, 'GET', '/1/mail_hostings/' + acc.hostingId + '/mailboxes/' + mailbox + '/aliases');
  const list    = data?.data?.aliases;
  if (!Array.isArray(list)) throw new Error('Unexpected Infomaniak response');
  return list.map(alias => {
    if (!alias) return null;
    const aliasAddress = alias.includes('@') ? alias : alias + '@' + domain;
    return { id: alias, aliasAddress, targetAddress: fa, provider: 'infomaniak', accountId: acc.id, accountLabel: acc.label };
  }).filter(Boolean);
}

async function ikCreateAlias(acc, aliasName) {
  const mailbox = acc.account.includes('@') ? acc.account.split('@')[0] : acc.account;
  const domain  = acc.account.includes('@') ? acc.account.split('@')[1] : acc.domain;
  const fa      = mailbox + '@' + domain;
  const fl      = aliasName.includes('@') ? aliasName : aliasName + '@' + domain;
  const alias   = fl.split('@')[0];
  await ikCall(acc, 'POST', '/1/mail_hostings/' + acc.hostingId + '/mailboxes/' + mailbox + '/aliases', { alias });
  return { id: alias, aliasAddress: fl, targetAddress: fa, provider: 'infomaniak', accountId: acc.id, accountLabel: acc.label };
}

async function ikDeleteAlias(alias, acc) {
  const mailbox    = acc.account.includes('@') ? acc.account.split('@')[0] : acc.account;
  const aliasName  = alias.id.includes('@') ? alias.id.split('@')[0] : alias.id;
  await ikCall(acc, 'DELETE', '/1/mail_hostings/' + acc.hostingId + '/mailboxes/' + mailbox + '/aliases/' + aliasName);
}

// ── SimpleLogin ───────────────────────────────────────────────────────────────
async function slCall(acc, method, path, body = null) {
  return pc('simplelogin', method, path, body, { accountId: acc?.id || '', token: acc?.token || '' });
}

async function slFetchForAccount(acc) {
  const aliases = [];
  let page = 0;
  while (true) {
    const data  = await slCall(acc, 'GET', '/api/v2/aliases?page_id=' + page);
    const items = data?.aliases || [];
    items.forEach(a => {
      aliases.push({
        id:             String(a.id),
        aliasAddress:   a.email,
        targetAddress:  acc.email || acc.label,
        provider:       'simplelogin',
        accountId:      acc.id,
        accountLabel:   acc.label,
        disabled:       !a.enabled,
        slNbForward:    a.nb_forward || 0,
        slNbReply:      a.nb_reply   || 0,
        slNbBlock:      a.nb_block   || 0,
        slLatestActivity: a.latest_activity || null,
        createdAt:      toEpoch(a.creation_timestamp || a.creation_date),
      });
      // SimpleLogin holds the note: one cleared there must clear here too.
      if (a.note && a.note.trim()) ps.notes[a.email] = a.note.trim();
      else delete ps.notes[a.email];
    });
    if (items.length < 20) break;
    page++;
  }
  return slDropHidden(aliases);
}

// SimpleLogin never lets a deleted address be created again: 30 days in its
// trash, then in the domain's trash, and only its website lifts that. So a
// delete from here pauses the alias and hides it (hiddenAliases in state.json),
// and creating the same address again brings it back (slRevive()).
// Hidden only while paused: re-enabled elsewhere, it shows again.
function slDropHidden(list) {
  const back  = [];
  const shown = list.filter(a => {
    const k = seenKey(a);
    if (!ps.hiddenAliases[k]) return true;
    if (a.disabled) return false;
    back.push(k); delete ps.hiddenAliases[k]; return true;
  });
  if (back.length) patchState({ hiddenUnset: back });
  return shown;
}

// After a 409 on create. The list search skips SimpleLogin's trash (a GET of
// /api/aliases/<id> does not), so a hit is a live alias of this account.
async function slRevive(acc, address, note) {
  const found = (await slCall(acc, 'POST', '/api/v2/aliases?page_id=0', { query: address }))?.aliases?.find(a => a.email === address);
  if (!found) throw new Error(address + ' cannot be created again: SimpleLogin keeps a deleted address blocked. If it is on your own domain, remove it from that domain\'s trash on app.simplelogin.io first.');
  const alias = { id: String(found.id), aliasAddress: address, targetAddress: acc.email || acc.label, provider: 'simplelogin', accountId: acc.id, accountLabel: acc.label };
  const k = seenKey(alias), wasHidden = !!ps.hiddenAliases[k];
  if (!found.enabled) await slToggleAlias(alias);
  // A deleted alias comes back with the new note, not the one it was deleted with.
  if (note || wasHidden) {
    await slCall(acc, 'PATCH', '/api/aliases/' + alias.id, { note: note || '' });
    if (note) ps.notes[address] = note; else delete ps.notes[address];
  }
  if (wasHidden) { delete ps.hiddenAliases[k]; await patchState({ hiddenUnset: [k] }); }
  return alias;
}

async function slGetOptions(acc) {
  if (ps.slOptions[acc.id]?.mailboxId) return ps.slOptions[acc.id];
  const [optData, mbData] = await Promise.all([
    slCall(acc, 'GET', '/api/v5/alias/options'),
    acc.mailboxId ? Promise.resolve(null) : slCall(acc, 'GET', '/api/mailboxes'),
  ]);
  const suffixes         = optData?.suffixes || [];
  const prefixSuggestion = optData?.prefix_suggestion || '';
  let mailboxId          = acc.mailboxId || 0;
  if (!mailboxId) {
    const def = (mbData?.mailboxes || []).find(m => m.default) || mbData?.mailboxes?.[0];
    if (def) mailboxId = def.id;
  }
  ps.slOptions[acc.id] = { suffixes, prefixSuggestion, mailboxId };
  return ps.slOptions[acc.id];
}

async function slCreateAlias(acc, prefix = '', note = '') {
  // Always fetch fresh options to avoid expired signed_suffix tokens
  delete ps.slOptions[acc.id];
  const opts = await slGetOptions(acc);
  // Match by domain — shared-domain suffixes carry a random word that changes each fetch
  const plainSuffix = ps.selectedSuffix[acc.id]?.suffix || null;
  let chosen;
  if (plainSuffix) {
    const domain = plainSuffix.slice(plainSuffix.indexOf('@'));
    chosen = opts.suffixes.find(s => s.suffix === plainSuffix)
          || opts.suffixes.find(s => s.suffix.endsWith(domain))
          || opts.suffixes[0];
  } else {
    chosen = opts.suffixes[0];
  }
  if (!chosen) throw new Error('No SimpleLogin suffix available');
  const mailboxId = acc.mailboxId || opts.mailboxId || 0;
  const body = {
    alias_prefix:  prefix || generateAliasName(),
    signed_suffix: chosen.signed_suffix || chosen['signed-suffix'],
    mailbox_ids:   [mailboxId],
  };
  if (note) body.note = note;
  let data;
  try { data = await slCall(acc, 'POST', '/api/v3/alias/custom/new', body); }
  catch (e) {
    if (!/\(HTTP 409\)$/.test(e.message)) throw e;
    return slRevive(acc, body.alias_prefix.toLowerCase() + chosen.suffix, note);
  }
  if (!data?.email) throw new Error(data?.error || data?.message || JSON.stringify(data) || 'SimpleLogin alias creation failed');
  return {
    id:           String(data.id),
    aliasAddress: data.email,
    targetAddress: acc.email || acc.label,
    provider:     'simplelogin',
    accountId:    acc.id,
    accountLabel: acc.label,
  };
}

// Pauses only: deleteAlias() then hides it. See slDropHidden().
async function slDeleteAlias(alias) {
  // toggle flips: a stale card may call enabled an alias already paused, which
  // the first call then re-enabled.
  if (!alias.disabled && await slToggleAlias(alias)) await slToggleAlias(alias);
}

async function slToggleAlias(alias) {
  const data = await slCall(accForAlias(alias), 'POST', '/api/aliases/' + alias.id + '/toggle');
  return data?.enabled ?? false;
}

async function slFetchContacts(alias) {
  const contacts = [];
  let page = 0;
  while (true) {
    const data  = await slCall(accForAlias(alias), 'GET', '/api/aliases/' + alias.id + '/contacts?page_id=' + page);
    const items = data?.contacts || [];
    contacts.push(...items);
    if (items.length < 20) break;
    page++;
  }
  return contacts;
}

async function slCreateContact(alias, email) {
  const data = await slCall(accForAlias(alias), 'POST', '/api/aliases/' + alias.id + '/contacts', { contact: email });
  if (!data?.id && !data?.existed) throw new Error(data?.error || 'Failed to create contact');
  return data;
}

// ── Addy ──────────────────────────────────────────────────────────────────────
async function addyCall(acc, method, path, body = null) {
  return pc('addy', method, path, body, { accountId: acc?.id || '', token: acc?.token || '' });
}

async function addyFetchForAccount(acc) {
  // Refresh subscription tier
  try {
    const details = await addyCall(acc, 'GET', '/api/v1/account-details');
    const info    = details?.data?.id ? details.data : (details?.data?.[0] ?? null);
    if (info) {
      const sub    = info.subscription;
      const endsAt = info.subscription_ends_at;
      const isFree = !sub || sub === 'free' || (endsAt && new Date(endsAt) < new Date());
      if (acc.isFree !== !!isFree) { acc.isFree = !!isFree; patchState({ accountSet: { [acc.id]: { isFree: acc.isFree } } }); }
    }
  } catch (_) {}
  const aliases = [];
  let page = 1;
  while (true) {
    const data  = await addyCall(acc, 'GET', '/api/v1/aliases?page[size]=100&page[number]=' + page);
    const items = data?.data || [];
    items.forEach(a => {
      if (acc.domain && a.domain !== acc.domain) return;
      const target = a.recipients?.[0]?.email || acc.email || acc.label;
      aliases.push({
        id:            a.id,
        aliasAddress:  a.email,
        targetAddress: target,
        provider:      'addy',
        accountId:     acc.id,
        accountLabel:  acc.label,
        disabled:      !a.active,
        addyNbForward: a.emails_forwarded || 0,
        addyNbReply:   a.emails_replied   || 0,
        addyNbBlock:   a.emails_blocked   || 0,
        createdAt:     toEpoch(a.created_at),
      });
      // Addy holds the note: one cleared there must clear here too.
      if (a.description && a.description.trim()) ps.notes[a.email] = a.description.trim();
      else delete ps.notes[a.email];
    });
    const lastPage = data?.meta?.last_page || 1;
    if (page >= lastPage) break;
    page++;
  }
  return aliases;
}

async function addyCreateAlias(acc, aliasName = '', note = '') {
  const body = { domain: acc.domain || 'anonaddy.me' };
  if (aliasName) body.local_part = aliasName;
  if (note) body.description = note;
  const data = await addyCall(acc, 'POST', '/api/v1/aliases', body);
  if (!data?.data?.email) throw new Error(data?.message || 'Addy alias creation failed');
  const a      = data.data;
  const target = a.recipients?.[0]?.email || acc.email || acc.label;
  return { id: a.id, aliasAddress: a.email, targetAddress: target, provider: 'addy', accountId: acc.id, accountLabel: acc.label };
}

async function addyDeleteAlias(alias) {
  await addyCall(accForAlias(alias), 'DELETE', '/api/v1/aliases/' + alias.id);
}

async function addyToggleAlias(alias, enable) {
  const acc = accForAlias(alias);
  if (enable) { await addyCall(acc, 'POST',   '/api/v1/active-aliases',            { id: alias.id }); }
  else        { await addyCall(acc, 'DELETE', '/api/v1/active-aliases/' + alias.id); }
}

// ── Cloudflare ────────────────────────────────────────────────────────────────
async function cfCall(acc, method, path, body = null) {
  const data = await pc('cloudflare', method, path, body, { accountId: acc?.id || '', token: acc?.token || '' });
  if (data && typeof data === 'object' && data.success === false) {
    throw new Error(data.errors?.[0]?.message || 'Cloudflare API error');
  }
  return data;
}

async function cfFetchForAccount(acc) {
  // 50 is Cloudflare's maximum page size: past it, every rule sits on a later page.
  const rules = [];
  for (let page = 1; ; page++) {
    const data  = await cfCall(acc, 'GET', '/zones/' + acc.zoneId + '/email/routing/rules?per_page=50&page=' + page);
    const batch = data?.result || [];
    rules.push(...batch);
    if (batch.length < 50 || page >= (data?.result_info?.total_pages || 1)) break;
  }
  return rules
    .filter(r => r.matchers?.some(m => m.type === 'literal' && m.field === 'to'))
    .map(r => {
      const matcher       = r.matchers.find(m => m.type === 'literal' && m.field === 'to');
      const action        = r.actions?.find(a => a.type === 'forward');
      const targetAddress = action?.value?.[0] || acc.targetAddress || acc.label;
      return { id: r.tag, aliasAddress: matcher.value, targetAddress, provider: 'cloudflare', accountId: acc.id, accountLabel: acc.label, disabled: !r.enabled, cfPriority: r.priority || 10 };
    });
}

async function cfCreateAlias(acc, aliasName) {
  const localPart    = aliasName.includes('@') ? aliasName.split('@')[0] : aliasName;
  const aliasAddress = localPart + '@' + acc.domain;
  const body = {
    name:     localPart,
    enabled:  true,
    matchers: [{ type: 'literal', field: 'to', value: aliasAddress }],
    actions:  [{ type: 'forward', value: [acc.targetAddress] }],
    priority: 10,
  };
  const data = await cfCall(acc, 'POST', '/zones/' + acc.zoneId + '/email/routing/rules', body);
  const rule = data?.result;
  return { id: rule?.tag || genId(), aliasAddress, targetAddress: acc.targetAddress, provider: 'cloudflare', accountId: acc.id, accountLabel: acc.label, cfPriority: 10 };
}

async function cfDeleteAlias(alias, acc) {
  await cfCall(acc, 'DELETE', '/zones/' + acc.zoneId + '/email/routing/rules/' + alias.id);
}

async function cfToggleAlias(alias, enable) {
  const acc = accForAlias(alias);
  if (!acc.id) throw new Error('Account not found');
  const body = {
    name:     alias.aliasAddress.split('@')[0],
    enabled:  enable,
    matchers: [{ type: 'literal', field: 'to', value: alias.aliasAddress }],
    actions:  [{ type: 'forward', value: [alias.targetAddress] }],
    priority: alias.cfPriority || 10,
  };
  await cfCall(acc, 'PUT', '/zones/' + acc.zoneId + '/email/routing/rules/' + alias.id, body);
}

// ── Haltman ───────────────────────────────────────────────────────────────────
async function haltmanCall(acc, method, path, body = null) {
  return pc('haltman', method, path, body, { accountId: acc?.id || '', token: acc?.token || '' });
}

async function haltmanFetchForAccount(acc) {
  const items = [];
  let offset = 0;
  const limit = 100;
  for (;;) {
    const data  = await haltmanCall(acc, 'GET', `/api/alias/list?limit=${limit}&offset=${offset}`);
    const batch = data?.items || [];
    for (const a of batch) {
      items.push({
        id:            String(a.id),
        aliasAddress:  a.address,
        targetAddress: a.goto || '',
        provider:      'haltman',
        accountId:     acc.id,
        accountLabel:  acc.label,
        disabled:      !a.active,
      });
    }
    if (batch.length < limit) break;
    offset += limit;
  }
  return items;
}

async function haltmanCreateAlias(acc, aliasName) {
  const data    = await haltmanCall(acc, 'POST', '/api/alias/create', { alias_handle: aliasName, alias_domain: acc.domain });
  const address = data?.data?.address || (aliasName + '@' + acc.domain);
  return { id: address, aliasAddress: address, targetAddress: data?.data?.goto || '',
           provider: 'haltman', accountId: acc.id, accountLabel: acc.label };
}

async function haltmanDeleteAlias(alias) {
  await haltmanCall(accForAlias(alias), 'POST', '/api/alias/delete', { alias: alias.aliasAddress });
}

// Turn a raw provider/proxy error into a human-readable explanation.
function describeProviderError(e) {
  const msg = (e && e.message) || String(e || '');
  // "msg (HTTP 502)", or a bare "HTTP 502" when the body carried no message.
  const m = msg.match(/HTTP (\d{3})\)?$/);
  const code = m ? parseInt(m[1], 10) : 0;
  if (/re-authenticate|session expired/i.test(msg)) return msg;
  if (code >= 500 || (code === 0 && /network error/i.test(msg)))
    return "The provider's service is currently unavailable — this is on their side, not your configuration. Try again later.";
  if (code === 429) return "Too many requests — the provider is rate-limiting. Wait a moment and refresh.";
  if (code === 401 || code === 403) return "Authentication failed — check this account's API token or keys.";
  if (code === 404) return "Not found — the account configuration may be incorrect.";
  if (/network error/i.test(msg)) return "Could not reach the provider — check network connectivity.";
  return msg;
}

// ── Alias cache (stale-while-revalidate) ──────────────────────────────────────
// Same idea as the dashboard: the last list paints the moment the popup opens,
// then the live fetch replaces it in one go. Display data only, never a token.
// localStorage is enough — losing it costs one spinner. Tied to the server URL
// so switching servers never shows the other one's aliases.
const ALIAS_CACHE_KEY = 'aliaser_alias_cache_v1';
function loadCachedAliases() {
  try {
    const d = JSON.parse(localStorage.getItem(ALIAS_CACHE_KEY));
    if (!d || d.url !== getProxy() || !Array.isArray(d.accounts) || !Array.isArray(d.aliases) || !d.aliases.length) return false;
    const isMap = v => !!v && typeof v === 'object' && !Array.isArray(v);
    ps.accounts  = d.accounts;
    ps.aliases   = d.aliases;
    ps.notes     = isMap(d.notes) ? d.notes : {};
    ps.aliasSeen = isMap(d.aliasSeen) ? d.aliasSeen : {};
    applyFilter();
    renderList();
    updateCount();
    return true;
  } catch (e) { return false; }
}
function saveCachedAliases() {
  try {
    localStorage.setItem(ALIAS_CACHE_KEY, JSON.stringify({
      url:       getProxy(),
      accounts:  ps.accounts.map(({ consumerKey: _ck, token: _t, ovhAppKey: _k, ovhAppSecret: _s, ...rest }) => rest),
      aliases:   ps.aliases.filter(a => !a.pending),
      notes:     ps.notes,
      aliasSeen: ps.aliasSeen,
    }));
  } catch (e) {}
}
function clearCachedAliases() {
  try { localStorage.removeItem(ALIAS_CACHE_KEY); } catch (e) {}
}

// ── Fetch all aliases ─────────────────────────────────────────────────────────
// A card action must not run on the cached copy (see the p-list click handler).
// _listsStarted settles once fetchAll() has been called, or once init() gave up;
// _accountFetch then holds one promise per account, settled once that account's
// fresh list is in ps.aliases (or its fetch failed).
const _accountFetch = {};
const _cardWaiting = new Set(); // "accountId|address" of rows whose click is waiting
let _markListsStarted;
const _listsStarted = new Promise(r => { _markListsStarted = r; });

// Progressive on an empty list: each provider's results are merged and rendered
// as soon as they arrive, so a slow or failing provider doesn't block the
// others. With a list already shown (the cache, or a refresh after a create)
// the fresh one replaces it in a single render at the end — per-provider
// repaints would reshuffle it under a date sort.
async function fetchAll() {
  const progressive = !ps.aliases.length;
  if (progressive) setListHtml('<div class="p-state"><div class="p-spinner"></div></div>');
  const apiProviders = new Set(['simplelogin', 'addy', 'cloudflare']);
  const labelFor     = { ovh: 'OVH', infomaniak: 'IK', simplelogin: 'SL', addy: 'Addy', cloudflare: 'CF', haltman: 'Haltman' };
  const fetchFor = acc => {
    switch (acc.provider) {
      case 'ovh':         return ovhFetchForAccount(acc);
      case 'infomaniak':  return ikFetchForAccount(acc);
      case 'simplelogin': return slFetchForAccount(acc);
      case 'addy':        return addyFetchForAccount(acc);
      case 'cloudflare':  return cfFetchForAccount(acc);
      case 'haltman':     return haltmanFetchForAccount(acc);
      default:            return Promise.resolve([]);
    }
  };
  // Drop aliases of accounts that no longer exist (a cache from before a removal).
  const validIds = new Set(ps.accounts.map(a => a.id));
  ps.aliases = ps.aliases.filter(a => validIds.has(a.accountId));
  ps.failedAccounts.clear();
  const tasks = ps.accounts.map(acc => _accountFetch[acc.id] =
    fetchFor(acc)
      .then(list => {
        let next = ps.aliases.filter(a => a.accountId !== acc.id);
        next = [...next, ...list];
        if (!apiProviders.has(acc.provider)) {
          const disabledForAcc = ps.disabledAliases.filter(d =>
            d.accountId === acc.id && !list.some(l => l.aliasAddress === d.aliasAddress)
          );
          next = [...next, ...disabledForAcc.map(d => ({ ...d, disabled: true }))];
        }
        ps.aliases = next;
        stampSeen(next);
        applyFilter();
        if (progressive) { renderList(); updateCount(); }
      })
      .catch(e => {
        ps.failedAccounts.add(acc.id);
        const lbl = labelFor[acc.provider] || acc.provider;
        showError(lbl + ' (' + acc.label + '): ' + describeProviderError(e));
      })
  );
  _markListsStarted();
  await Promise.allSettled(tasks);
  applyFilter();
  renderList();
  updateCount();
  // Every provider failed (offline): keep the previous cache, it is still usable.
  if (ps.failedAccounts.size < ps.accounts.length) saveCachedAliases();
  await saveSeen();
}

// ── Create alias ──────────────────────────────────────────────────────────────
async function createAlias(name, note = '') {
  const acc = ps.accounts.find(a => a.id === ps.selectedAccountId);
  if (!acc) throw new Error('No account selected');
  switch (acc.provider) {
    case 'ovh':         return (await ovhCreateAlias(acc, name)).aliasAddress;
    case 'infomaniak':  return (await ikCreateAlias(acc, name)).aliasAddress;
    case 'simplelogin': return (await slCreateAlias(acc, name, note)).aliasAddress;
    case 'addy':        return (await addyCreateAlias(acc, acc.isFree ? '' : name, note)).aliasAddress;
    case 'cloudflare':  return (await cfCreateAlias(acc, name)).aliasAddress;
    case 'haltman':     return (await haltmanCreateAlias(acc, name)).aliasAddress;
    default: throw new Error('Unsupported provider');
  }
}

// ── Delete alias ──────────────────────────────────────────────────────────────
async function deleteAlias(alias) {
  const acc = ps.accounts.find(a => a.id === alias.accountId);
  // A disabled OVH/IK/Haltman alias was already deleted at the provider; it only
  // lives in disabledAliases, so dropping that entry is the whole delete.
  const localOnly = alias.disabled && ['ovh', 'infomaniak', 'haltman'].includes(alias.provider);
  if (!localOnly) switch (alias.provider) {
    case 'ovh':         await ovhDeleteAlias(alias, acc);  break;
    case 'infomaniak':  await ikDeleteAlias(alias, acc);   break;
    case 'simplelogin': await slDeleteAlias(alias);        break;
    case 'addy':        await addyDeleteAlias(alias);      break;
    case 'cloudflare':  await cfDeleteAlias(alias, acc);   break;
    case 'haltman':     await haltmanDeleteAlias(alias);   break;
  }
  // By address, not id: disabled entries carry no id.
  ps.aliases = ps.aliases.filter(a => !(a.aliasAddress === alias.aliasAddress && a.accountId === alias.accountId));
  ps.disabledAliases = ps.disabledAliases.filter(d =>
    !(d.aliasAddress === alias.aliasAddress && d.accountId === alias.accountId)
  );
  // Like the dashboard: recreating the address later must not resurrect the old
  // date, note or Addy contacts. These were only dropped from memory before.
  delete ps.aliasSeen[seenKey(alias)];
  delete _seenNew[seenKey(alias)];
  delete ps.notes[alias.aliasAddress];
  saveNotes({ [alias.aliasAddress]: null });
  if (alias.provider === 'addy' && ps.addyContacts[alias.id]) { delete ps.addyContacts[alias.id]; saveAddyContacts(alias.id); }
  const hide = alias.provider === 'simplelogin' ? { hiddenSet: { [seenKey(alias)]: Date.now() } } : {};
  Object.assign(ps.hiddenAliases, hide.hiddenSet);
  await patchState({ disabledUnset: [{ accountId: alias.accountId, aliasAddress: alias.aliasAddress }], seenUnset: [seenKey(alias)], ...hide });
  applyFilter();
  renderList();
  updateCount();
}

// ── Toggle alias (all providers) ──────────────────────────────────────────────
async function toggleAlias(alias) {
  const acc      = ps.accounts.find(a => a.id === alias.accountId);
  const enabling = !!alias.disabled; // true = we're re-enabling

  // Optimistic update
  alias.disabled = !enabling;
  applyFilter(); renderList();

  try {
    if (enabling) {
      switch (alias.provider) {
        case 'simplelogin': await slToggleAlias(alias);           break;
        case 'addy':        await addyToggleAlias(alias, true);   break;
        case 'cloudflare':  await cfToggleAlias(alias, true);     break;
        case 'ovh':
        case 'infomaniak':
        case 'haltman': {
          const name     = alias.aliasAddress.includes('@') ? alias.aliasAddress.split('@')[0] : alias.aliasAddress;
          const newAlias = alias.provider === 'infomaniak' ? await ikCreateAlias(acc, name)
                         : alias.provider === 'haltman'    ? await haltmanCreateAlias(acc, name)
                         :                                   await ovhCreateAlias(acc, name);
          const i = ps.aliases.findIndex(a => a.aliasAddress === alias.aliasAddress && a.accountId === alias.accountId);
          if (i !== -1) ps.aliases[i] = { ...newAlias, disabled: false };
          ps.disabledAliases = ps.disabledAliases.filter(d =>
            !(d.aliasAddress === alias.aliasAddress && d.accountId === alias.accountId)
          );
          await patchState({ disabledUnset: [{ accountId: alias.accountId, aliasAddress: alias.aliasAddress }] });
          break;
        }
      }
    } else {
      switch (alias.provider) {
        case 'simplelogin': await slToggleAlias(alias);           break;
        case 'addy':        await addyToggleAlias(alias, false);  break;
        case 'cloudflare':  await cfToggleAlias(alias, false);    break;
        case 'ovh':
        case 'infomaniak':
        case 'haltman': {
          await checkPatchRoutes(); // before the delete: the server must be able to record it
          if      (alias.provider === 'infomaniak') await ikDeleteAlias(alias, acc);
          else if (alias.provider === 'haltman')    await haltmanDeleteAlias(alias);
          else                                      await ovhDeleteAlias(alias, acc);
          const { id: _, pending: __, ...rest } = alias;
          const entry = { ...rest, disabled: true };
          if (!ps.disabledAliases.some(d => d.aliasAddress === rest.aliasAddress && d.accountId === rest.accountId))
            ps.disabledAliases.push(entry);
          await patchState({ disabledSet: [entry] });
          break;
        }
      }
    }
  } catch (e) {
    alias.disabled = enabling; // revert
    applyFilter(); renderList();
    throw e;
  }

  applyFilter(); renderList();
}

// ── Contacts panel ─────────────────────────────────────────────────────────────
let _contactsAlias = null;

async function openContacts(alias) {
  _contactsAlias = alias;
  document.getElementById('contacts-alias-label').textContent = alias.aliasAddress;
  document.getElementById('contacts-new-email').value = '';
  document.getElementById('contacts-add-btn').disabled = false;
  setHTML(document.getElementById('contacts-list'), '<div class="contacts-state"><div class="p-spinner"></div></div>');
  document.getElementById('contacts-panel').classList.add('open');
  if (alias.provider === 'addy') {
    // No Addy contacts API: the reverse address is derived from the alias, so
    // the list is whatever we cached server-side.
    renderContacts(ps.addyContacts[alias.id] || []);
    return;
  }
  try {
    const contacts = await slFetchContacts(alias);
    renderContacts(contacts);
  } catch (e) {
    setHTML(document.getElementById('contacts-list'), `<div class="contacts-state">Error: ${esc(e.message)}</div>`);
  }
}

function closeContacts() {
  _contactsAlias = null;
  document.getElementById('contacts-panel').classList.remove('open');
}

function renderContacts(contacts) {
  const el = document.getElementById('contacts-list');
  if (!contacts.length) {
    setHTML(el, '<div class="contacts-state">No contacts yet.<br>Add one to get a reverse alias.</div>');
    return;
  }
  const isAddy = _contactsAlias?.provider === 'addy';
  setHTML(el, contacts.map(c => {
    if (isAddy) {
      return `<div class="contact-item" data-contact-email="${esc(c.email)}">
      <div class="contact-info">
        <div class="contact-email">${esc(c.email)}</div>
        <div class="contact-reverse">${esc(c.reverse)}</div>
      </div>
      <div class="contact-actions">
        <button class="contact-btn del-contact-btn" data-contact-email="${esc(c.email)}" title="Delete contact">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <polyline points="3 6 5 6 21 6"/>
            <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
          </svg>
        </button>
        <button class="contact-btn copy-btn" data-reverse="${esc(c.reverse)}" title="Copy reverse alias">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <rect x="9" y="9" width="13" height="13" rx="2"/>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
        </button>
      </div>
    </div>`;
    }
    const raw     = c.reverse_alias || '';
    const match   = raw.match(/<([^>]+)>/);
    const reverse = match ? match[1] : raw;
    const email   = c.contact;
    const blocked = !!c.block_forward;
    const cid     = String(c.id);
    return `<div class="contact-item${blocked ? ' is-blocked' : ''}" data-contact-id="${esc(cid)}">
      <div class="contact-info">
        <div class="contact-email">${esc(email)}</div>
        <div class="contact-reverse">${esc(reverse)}</div>
      </div>
      <div class="contact-actions">
        <button class="contact-btn block-btn${blocked ? ' is-blocked-btn' : ''}" data-contact-id="${esc(cid)}" title="${blocked ? 'Unblock' : 'Block'}">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>
          </svg>
        </button>
        <button class="contact-btn copy-btn" data-reverse="${esc(reverse)}" title="Copy reverse alias">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <rect x="9" y="9" width="13" height="13" rx="2"/>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
        </button>
      </div>
    </div>`;
  }).join(''));
}

document.getElementById('contacts-close').addEventListener('click', closeContacts);

document.getElementById('contacts-list').addEventListener('click', async e => {
  const delBtn = e.target.closest('.del-contact-btn');
  if (delBtn && _contactsAlias?.provider === 'addy') {
    const email = delBtn.dataset.contactEmail;
    const list  = ps.addyContacts[_contactsAlias.id] || [];
    ps.addyContacts[_contactsAlias.id] = list.filter(c => c.email !== email);
    await saveAddyContacts(_contactsAlias.id);
    renderContacts(ps.addyContacts[_contactsAlias.id]);
    return;
  }
  const blockBtn = e.target.closest('.block-btn');
  if (blockBtn) {
    blockBtn.disabled = true;
    try {
      const acc     = ps.accounts.find(a => a.id === _contactsAlias?.accountId);
      const data    = await slCall(acc, 'POST', '/api/contacts/' + blockBtn.dataset.contactId + '/toggle');
      const blocked = !!(data?.block_forward);
      blockBtn.closest('.contact-item')?.classList.toggle('is-blocked', blocked);
      blockBtn.classList.toggle('is-blocked-btn', blocked);
      blockBtn.title = blocked ? 'Unblock' : 'Block';
    } catch (e) { showError('Failed: ' + e.message); }
    blockBtn.disabled = false;
    return;
  }
  const copyBtn = e.target.closest('.copy-btn');
  if (copyBtn) {
    navigator.clipboard?.writeText(copyBtn.dataset.reverse).catch(() => {});
    showToast('Copied');
  }
});

document.getElementById('contacts-add-btn').addEventListener('click', async () => {
  const input = document.getElementById('contacts-new-email');
  const email = input.value.trim();
  if (!email || !email.includes('@')) { showError('Enter a valid email address'); return; }
  const btn = document.getElementById('contacts-add-btn');
  btn.disabled = true;
  try {
    if (_contactsAlias?.provider === 'addy') {
      const list = ps.addyContacts[_contactsAlias.id] || (ps.addyContacts[_contactsAlias.id] = []);
      if (list.some(c => c.email === email)) throw new Error('This contact already exists.');
      const reverse = addyBuildReverseAddress(_contactsAlias.aliasAddress, email);
      list.push({ email, reverse });
      await saveAddyContacts(_contactsAlias.id);
      input.value = '';
      renderContacts(list);
      navigator.clipboard?.writeText(reverse).catch(() => {});
      showToast('Reverse alias copied');
    } else {
      await slCreateContact(_contactsAlias, email);
      input.value = '';
      renderContacts(await slFetchContacts(_contactsAlias));
    }
  } catch (e) { showError('Failed: ' + e.message); }
  btn.disabled = false;
});

document.getElementById('contacts-new-email').addEventListener('keydown', e => {
  if (e.key === 'Enter') document.getElementById('contacts-add-btn').click();
});

// ── Sorting ───────────────────────────────────────────────────────────────────
// Same four orders as the dashboard. Only SimpleLogin and Addy hand back a
// creation date; for OVH, Infomaniak, Cloudflare and Haltman the date is the
// first time an Aliaser client saw the alias — recorded in state.json as
// aliasSeen, so the popup and the dashboard agree on it.
const SORT_LS_KEY  = 'aliaser_sort';
const SORT_DEFAULT = 'name-asc';
const SORTS = {
  'name-asc':  { label: 'Name A → Z',   cmp: (a, b) => byName(a, b) },
  'name-desc': { label: 'Name Z → A',   cmp: (a, b) => byName(b, a) },
  'date-desc': { label: 'Newest first', cmp: (a, b) => dateOf(b) - dateOf(a) || byName(a, b) },
  'date-asc':  { label: 'Oldest first', cmp: (a, b) => dateOf(a) - dateOf(b) || byName(a, b) },
};
function byName(a, b) { return (a.aliasAddress || '').localeCompare(b.aliasAddress || ''); }
function seenKey(a)   { return a.accountId + '|' + a.aliasAddress; }
// Unix seconds (SimpleLogin) or a date string, ISO or space-separated (Addy —
// Safari rejects the space form). 0 when unusable: those sort last.
function toEpoch(v) {
  if (typeof v === 'number') return v > 1e11 ? v : v * 1000;
  if (!v) return 0;
  const t = Date.parse(String(v).replace(' ', 'T'));
  return isFinite(t) ? t : 0;
}
function dateOf(a) { return a.createdAt || ps.aliasSeen[seenKey(a)] || 0; }
// Stamps every alias no client has seen before. Queues the new stamps instead
// of saving: one write at the end of the refresh is enough.
let _seenNew = {};
function stampSeen(list) {
  list.forEach(a => {
    const k = seenKey(a);
    if (!ps.aliasSeen[k]) { ps.aliasSeen[k] = a.createdAt || Date.now(); _seenNew[k] = ps.aliasSeen[k]; }
  });
}
// A view preference, not a credential — losing it to "clear browsing data" only
// restores the default order, so localStorage is good enough here.
try { const s = localStorage.getItem(SORT_LS_KEY); if (s && SORTS[s]) ps.sortKey = s; } catch (e) {}

// ── Filter ────────────────────────────────────────────────────────────────────
function applyFilter() {
  const q = ps.searchQuery.toLowerCase();
  ps.filtered = (q
    ? ps.aliases.filter(a =>
        a.aliasAddress.toLowerCase().includes(q) ||
        (a.targetAddress || '').toLowerCase().includes(q) ||
        (a.accountLabel || '').toLowerCase().includes(q) ||
        (ps.notes[a.aliasAddress] || '').toLowerCase().includes(q))
    : [...ps.aliases]
  ).sort((SORTS[ps.sortKey] || SORTS[SORT_DEFAULT]).cmp);
}

// ── Render ────────────────────────────────────────────────────────────────────
function setListHtml(html) {
  setHTML(document.getElementById('p-list'), html);
}

function renderList() {
  if (!ps.filtered.length) {
    setListHtml(`<div class="p-state">${ps.aliases.length === 0 ? 'No aliases yet' : 'No results'}</div>`);
    return;
  }
  setHTML(document.getElementById('p-list'), ps.filtered.map(a => {
    const at      = a.aliasAddress.indexOf('@');
    const local   = at >= 0 ? a.aliasAddress.slice(0, at) : a.aliasAddress;
    const domain  = at >= 0 ? a.aliasAddress.slice(at)    : '';
    const note    = ps.notes[a.aliasAddress] || '';
    const disabled = !!a.disabled;
    const isSl    = a.provider === 'simplelogin';
    const hasContacts = isSl || a.provider === 'addy';

    const btnToggle = `
      <button class="p-btn toggle-btn" data-id="${esc(a.id)}" title="${disabled ? 'Enable' : 'Disable'}">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          ${disabled
            ? `<polygon points="5 3 19 12 5 21 5 3"/>`
            : `<rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/>`}
        </svg>
      </button>`;

    const btnContacts = hasContacts ? `
      <button class="p-btn contacts-btn" data-id="${esc(a.id)}" title="Contacts">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>
          <circle cx="9" cy="7" r="4"/>
          <path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>
        </svg>
      </button>` : '';

    return `<div class="p-item${disabled ? ' is-disabled' : ''}" data-id="${esc(a.id)}" data-account="${esc(a.accountId)}" data-address="${esc(a.aliasAddress)}">
      <div class="p-item-addr">
        <div class="p-item-local">${ps.failedAccounts.has(a.accountId) ? '<span class="p-stale" title="Provider unreachable — showing the last cached copy"><svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></span>' : ''}${esc(local)}<span class="p-item-domain">${esc(domain)}</span></div>
        ${note ? `<div class="p-item-note">${esc(note)}</div>` : ''}
      </div>
      <div class="p-actions">
        <button class="p-btn copy-btn" data-id="${esc(a.id)}" title="Copy">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <rect x="9" y="9" width="13" height="13" rx="2"/>
            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
          </svg>
        </button>
        ${btnContacts}
        <button class="p-btn note-btn" data-id="${esc(a.id)}" title="Edit note">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
            <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
          </svg>
        </button>
        <button class="p-btn danger delete-btn" data-id="${esc(a.id)}" title="Delete">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
            <polyline points="3 6 5 6 21 6"/>
            <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
            <path d="M10 11v6"/><path d="M14 11v6"/>
            <path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>
          </svg>
        </button>
        ${btnToggle}
      </div>
    </div>`;
  }).join(''));
}

function updateCount() {
  const el = document.getElementById('popup-alias-count');
  if (!el) return;
  const n = ps.aliases.length;
  if (n > 0) { el.textContent = `${n} alias${n > 1 ? 'es' : ''}`; el.classList.add('visible'); }
  else el.classList.remove('visible');
}

// ── Account pills ─────────────────────────────────────────────────────────────
function renderPills() {
  const el = document.getElementById('p-pills');
  setHTML(el, ps.accounts.map(acc =>
    `<button class="p-pill${acc.id === ps.selectedAccountId ? ' active' : ''}" data-id="${esc(acc.id)}">${esc(acc.label)}</button>`
  ).join(''));
}

async function selectAccount(id) {
  ps.selectedAccountId = id;
  renderPills();
  const acc        = ps.accounts.find(a => a.id === id);
  const isAddyFree = acc?.provider === 'addy' && !!acc?.isFree;

  const nameWrap = document.getElementById('p-name-wrap');
  if (nameWrap) nameWrap.style.display = isAddyFree ? 'none' : '';

  if (acc?.provider === 'simplelogin') {
    await loadSlOptions(acc);
    populateSlSuffixSelect(acc);
    document.getElementById('p-suffix-field').style.display = '';
  } else {
    document.getElementById('p-suffix-field').style.display = 'none';
  }
  updatePreview();
}

async function loadSlOptions(acc) {
  const opts = await slGetOptions(acc);
  if (!ps.selectedSuffix[acc.id] && opts.suffixes.length)
    ps.selectedSuffix[acc.id] = opts.suffixes[0];
}

function populateSlSuffixSelect(acc) {
  const sel      = document.getElementById('p-suffix-select');
  const suffixes = ps.slOptions[acc.id]?.suffixes || [];
  if (!sel || !suffixes.length) return;
  const all      = acc.isPremium ? suffixes : suffixes.filter(s => !(s.is_custom || s.premium));
  const sorted   = [...all].sort((a, b) => ((b.is_custom || b.premium) ? 1 : 0) - ((a.is_custom || a.premium) ? 1 : 0));
  const current  = ps.selectedSuffix[acc.id];
  setHTML(sel, sorted.map(s => {
    const label = (s.is_custom || s.premium) ? '★ ' + s.suffix : s.suffix;
    return `<option value="${esc(s.signed_suffix || s['signed-suffix'] || '')}">${esc(label)}</option>`;
  }).join(''));
  const signed   = current?.signed_suffix || current?.['signed-suffix'] || sorted[0]?.signed_suffix || '';
  sel.value      = signed;
  // Sync selected state to dropdown
  const chosen   = sorted.find(s => (s.signed_suffix || s['signed-suffix']) === sel.value) || sorted[0];
  if (chosen) ps.selectedSuffix[acc.id] = chosen;
}

// ── Preview ───────────────────────────────────────────────────────────────────
function updatePreview() {
  const name = document.getElementById('p-name').value.trim();
  const acc  = ps.accounts.find(a => a.id === ps.selectedAccountId);
  const prev = document.getElementById('p-preview');
  const btn  = document.getElementById('p-create-btn');
  const _pt  = (t, ph) => {
    const _s = document.createElement('span');
    _s.textContent = t;
    prev.replaceChildren(_s);
    prev.classList.toggle('p-preview-ph', !!ph);
  };

  if (!acc) { prev.replaceChildren(); btn.disabled = true; return; }

  const isAddyFree = acc.provider === 'addy' && !!acc.isFree;
  if (isAddyFree) { _pt('Auto-generated', true); btn.disabled = false; return; }

  if (acc.provider === 'simplelogin') {
    const selEl  = document.getElementById('p-suffix-select');
    const suf    = selEl?.value
      ? (ps.slOptions[acc.id]?.suffixes || []).find(s => (s.signed_suffix || s['signed-suffix']) === selEl.value) || ps.selectedSuffix[acc.id]
      : ps.selectedSuffix[acc.id];
    const suffix = suf ? suf.suffix : (acc.domain ? '@' + acc.domain : '');
    _pt((name || 'alias') + suffix, !name);
    btn.disabled = !name;
  } else {
    const domain = acc.domain || (acc.account?.includes('@') ? acc.account.split('@')[1] : '');
    if (domain) {
      _pt(name ? `${name}@${domain}` : `alias@${domain}`, !name);
    } else {
      _pt('alias@domain.xxx', true);
    }
    btn.disabled = !name;
  }

  // scrollWidth before the popup has finished loading reports 0 — measure
  // after load when we're not there yet.
  const _doOverflow = () => {
    const span = prev.querySelector('span');
    prev.classList.toggle('preview-overflow', !!span && span.scrollWidth > prev.clientWidth);
  };
  if (document.readyState === 'complete') {
    requestAnimationFrame(_doOverflow);
  } else {
    window.addEventListener('load', () => requestAnimationFrame(_doOverflow), { once: true });
  }
}

// ── Auto-fill from current tab ────────────────────────────────────────────────
function fillFromTab() {
  chrome.tabs.query({ active: true, currentWindow: true }).then(tabs => {
    try {
      const url   = new URL(tabs[0]?.url || '');
      const host  = url.hostname.replace(/^www\./, '');
      ps.currentTabHost = host;
      const parts = host.split('.');
      const name  = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
      if (name) { document.getElementById('p-name').value = name; updatePreview(); }
    } catch (_) {}
  }).catch(() => {});
}

// ── Events ────────────────────────────────────────────────────────────────────
document.getElementById('p-name').addEventListener('input', updatePreview);

document.getElementById('p-rand-btn').addEventListener('click', () => {
  document.getElementById('p-name').value = generateAliasName();
  updatePreview();
  document.getElementById('p-name').focus();
});

document.getElementById('p-name').addEventListener('keydown', e => {
  if (e.key === 'Enter' && !document.getElementById('p-create-btn').disabled)
    document.getElementById('p-create-btn').click();
});

document.getElementById('p-pills').addEventListener('click', e => {
  const pill = e.target.closest('.p-pill');
  if (pill) selectAccount(pill.dataset.id);
});

// Chrome on macOS opens the popup without focus: the click that activates its
// window also blurs the select, which closes the menu it just opened. Swallow
// that click and open the menu once the window is active. Chrome only.
let _windowFocusAt = -Infinity;
window.addEventListener('focus', () => { _windowFocusAt = performance.now(); });
document.getElementById('p-suffix-select').addEventListener('mousedown', e => {
  const sel = document.getElementById('p-suffix-select');
  if (typeof sel.showPicker !== 'function') return;
  if (document.hasFocus() && performance.now() - _windowFocusAt > 100) return;
  e.preventDefault();
  setTimeout(() => {
    sel.focus();
    try { sel.showPicker(); } catch (_) { /* activation expired: the next click opens it */ }
  }, 50);
});

document.getElementById('p-suffix-select').addEventListener('change', function () {
  const acc = ps.accounts.find(a => a.id === ps.selectedAccountId);
  if (acc) {
    const found = (ps.slOptions[acc.id]?.suffixes || []).find(s => (s.signed_suffix || s['signed-suffix']) === this.value);
    if (found) { ps.selectedSuffix[acc.id] = found; updatePreview(); }
  }
});

const BTN_HTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg> Create &amp; copy alias`;

document.getElementById('p-create-btn').addEventListener('click', async () => {
  const acc        = ps.accounts.find(a => a.id === ps.selectedAccountId);
  const isAddyFree = acc?.provider === 'addy' && !!acc?.isFree;
  const name       = document.getElementById('p-name').value.trim();
  if (!name && !isAddyFree) return;
  const btn = document.getElementById('p-create-btn');
  btn.disabled = true;
  setHTML(btn, `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg> Creating…`);
  try {
    const noteText = ps.currentTabHost ? 'Used on ' + ps.currentTabHost : '';
    const addr = await createAlias(name, noteText);
    if (noteText) { ps.notes[addr] = noteText; saveNotes({ [addr]: noteText }); }
    showToast(addr, 3500);
    navigator.clipboard?.writeText(addr).catch(() => {});
    document.getElementById('p-name').value = '';
    document.getElementById('p-preview').textContent = '';
    setHTML(btn, BTN_HTML);
    btn.disabled  = true;
    fetchAll();
  } catch (e) {
    showError('Failed: ' + e.message);
    setHTML(btn, BTN_HTML);
    btn.disabled  = false;
  }
});

document.getElementById('p-search').addEventListener('input', e => {
  ps.searchQuery = e.target.value;
  applyFilter();
  renderList();
});

// ── Sort menu ─────────────────────────────────────────────────────────────────
// Dropdown anchored to the button sitting right of the search field. No bottom
// sheet here — the popup is 420×580, a dropdown is the whole story.
function renderSortMenu() {
  setHTML(document.getElementById('p-sort-menu'), Object.keys(SORTS).map(k =>
    `<button class="p-sort-opt${k === ps.sortKey ? ' p-sort-opt-active' : ''}" data-sort="${esc(k)}">
      <span>${esc(SORTS[k].label)}</span>
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><polyline points="20 6 9 17 4 12"/></svg>
    </button>`).join(''));
  document.getElementById('p-sort-btn').classList.toggle('active', ps.sortKey !== SORT_DEFAULT);
}
document.getElementById('p-sort-btn').addEventListener('click', e => {
  // Without this the document-level handler below closes it right back.
  e.stopPropagation();
  const menu = document.getElementById('p-sort-menu');
  if (menu.classList.contains('open')) { menu.classList.remove('open'); return; }
  renderSortMenu();
  menu.classList.add('open');
});
document.getElementById('p-sort-menu').addEventListener('click', e => {
  const opt = e.target.closest('.p-sort-opt');
  if (!opt) return;
  ps.sortKey = SORTS[opt.dataset.sort] ? opt.dataset.sort : SORT_DEFAULT;
  try { localStorage.setItem(SORT_LS_KEY, ps.sortKey); } catch (err) {}
  document.getElementById('p-sort-menu').classList.remove('open');
  renderSortMenu();
  applyFilter();
  renderList();
  // The order changed under the user — put them back at the top of the list.
  document.getElementById('p-list').scrollTop = 0;
});
document.addEventListener('click', () => document.getElementById('p-sort-menu').classList.remove('open'));
renderSortMenu();

document.getElementById('p-list').addEventListener('click', async e => {
  // Match on address AND accountId, not id: a disabled OVH/IK/Haltman entry
  // written without an id would never match, and Infomaniak ids are just the
  // local part, so the same name on two IK accounts would hit the wrong row.
  const item = e.target.closest('.p-item');
  if (!item) return;
  const { address, account } = item.dataset;
  const find  = () => ps.aliases.find(a => a.aliasAddress === address && a.accountId === account);
  const shown = find();
  if (!shown) return;

  if (e.target.closest('.copy-btn')) {
    navigator.clipboard?.writeText(shown.aliasAddress).catch(() => {}); showToast('Copied');
    return;
  }
  if (!e.target.closest('.contacts-btn, .toggle-btn, .note-btn, .delete-btn')) return;
  // Everything else acts on the provider, so wait for this account's fresh list
  // and use that copy: the cached one can be out of date (an OVH alias
  // re-enabled from the dashboard comes back under a new id), and before
  // loadPopupState() its account has no OVH consumer key.
  // One click per card while it waits: a second one would queue and fire too,
  // and two SimpleLogin toggles cancel out. The dimmed row says it is coming.
  const key = account + '|' + address;
  if (_cardWaiting.has(key)) return;
  _cardWaiting.add(key); item.style.opacity = '.5';
  try { await _listsStarted; await _accountFetch[account]; }
  finally { _cardWaiting.delete(key); item.style.opacity = ''; }
  const alias = find();
  if (!alias) return;
  if (e.target.closest('.contacts-btn')) { openContacts(alias); return; }
  if (e.target.closest('.toggle-btn')) {
    toggleAlias(alias).catch(err => showError('Toggle failed: ' + err.message));
    return;
  }
  if (e.target.closest('.note-btn')) { openNote(alias); return; }
  if (e.target.closest('.delete-btn')) {
    askDelete(alias);
    return;
  }
});

// ── Edit note ─────────────────────────────────────────────────────────────────
// Same storage as the dashboard: SL and Addy keep the note on the provider,
// every provider also keeps it in notes.json.
let _noteAlias = null;
function openNote(alias) {
  _noteAlias = alias;
  document.getElementById('p-note-alias').textContent = alias.aliasAddress;
  const input = document.getElementById('p-note-input');
  input.value = ps.notes[alias.aliasAddress] || '';
  document.getElementById('p-note').classList.add('open');
  input.focus();
}
function closeNote() {
  _noteAlias = null;
  document.getElementById('p-note').classList.remove('open');
}
document.getElementById('p-note-cancel').addEventListener('click', closeNote);
document.getElementById('p-note').addEventListener('click', e => {
  if (e.target === document.getElementById('p-note')) closeNote();
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && _noteAlias) closeNote();
});
document.getElementById('p-note-save').addEventListener('click', () => {
  const alias = _noteAlias;
  if (!alias) return;
  const note = document.getElementById('p-note-input').value.trim();
  closeNote();
  if (note) ps.notes[alias.aliasAddress] = note;
  else delete ps.notes[alias.aliasAddress];
  applyFilter(); renderList(); saveCachedAliases();
  const acc = accForAlias(alias);
  const sync =
    alias.provider === 'simplelogin' ? slCall(acc, 'PATCH', '/api/aliases/' + alias.id, { note }) :
    alias.provider === 'addy'        ? addyCall(acc, 'PATCH', '/api/v1/aliases/' + alias.id, { description: note }) :
    null;
  sync?.catch(err => showError('Note not saved on the provider: ' + err.message));
  saveNotes({ [alias.aliasAddress]: note || null });
});

// ── Delete confirmation ───────────────────────────────────────────────────────
// Deleting an alias is irreversible and there is no undo, so the popup asks
// first — the same guard the dashboard has. textContent, never innerHTML: the
// address comes from the provider.
let _pendingDelete = null;
function askDelete(alias) {
  _pendingDelete = alias;
  document.getElementById('p-confirm-alias').textContent = alias.aliasAddress;
  document.getElementById('p-confirm').classList.add('open');
}
function closeConfirm() {
  _pendingDelete = null;
  document.getElementById('p-confirm').classList.remove('open');
}
document.getElementById('p-confirm-cancel').addEventListener('click', closeConfirm);
document.getElementById('p-confirm').addEventListener('click', e => {
  if (e.target === document.getElementById('p-confirm')) closeConfirm();
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && _pendingDelete) closeConfirm();
});
document.getElementById('p-confirm-delete').addEventListener('click', () => {
  const alias = _pendingDelete;
  closeConfirm();
  if (alias) deleteAlias(alias).catch(err => showError('Delete failed: ' + err.message));
});

// ── Init ──────────────────────────────────────────────────────────────────────
async function init() {
  if (window.ALIASER_SETUP_MODE) return;

  if (!loadCachedAliases()) setListHtml('<div class="p-state"><div class="p-spinner"></div></div>');
  try {
    await loadPopupState();

    if (!ps.accounts.length) {
      clearCachedAliases();
      document.getElementById('p-create-section').style.display = 'none';
      setListHtml('<div class="p-state">No accounts configured.<br>Open the dashboard to add one.</div>');
      return;
    }

    const def = ps.accounts.find(a => a.isDefault) || ps.accounts[0];
    ps.selectedAccountId = def.id;
    renderPills();

    const isAddyFree = def.provider === 'addy' && !!def.isFree;
    const nameWrap   = document.getElementById('p-name-wrap');
    if (nameWrap) nameWrap.style.display = isAddyFree ? 'none' : '';

    // Before the SL options: a slow SimpleLogin must not hold back every list.
    fetchAll();
    if (def.provider === 'simplelogin') {
      try {
        await loadSlOptions(def);
        populateSlSuffixSelect(def);
        document.getElementById('p-suffix-field').style.display = '';
      } catch (e) { /* provider hiccup shouldn't break the whole popup */ }
    }

    fillFromTab();
  } catch (e) {
    const isAuth = /authorized|device token|HTTP 401/i.test(e.message || '');
    if (isAuth) clearCachedAliases();
    showError(isAuth ? 'Sign-in required — set a device token' : 'Cannot connect to server');
    const url = getProxy();
    const head = isAuth
      ? 'This server requires sign-in. Paste a device token in Options.'
      : 'Could not connect to server.';
    setListHtml(
      '<div class="p-state">' + head + '<br>' +
      '<span style="font-size:.7rem;color:var(--text-dim);word-break:break-all">' + esc(url) + '</span><br>' +
      '<span style="font-size:.7rem;color:var(--text-dim)">' + esc(e.message || String(e)) + '</span><br><br>' +
      '<button id="p-open-options" style="background:var(--accent);color:#fff;border:none;border-radius:8px;padding:8px 16px;font-size:.8rem;font-weight:500;cursor:pointer">Open Options</button>' +
      '</div>'
    );
    document.getElementById('p-open-options')?.addEventListener('click', () => chrome.runtime.openOptionsPage());
  } finally {
    _markListsStarted(); // no refresh coming: never leave a card click waiting
  }
}

window.ALIASER_INIT = init;
(window.ALIASER_CONFIG_READY || Promise.resolve()).then(() => {
  if (!window.ALIASER_SETUP_MODE) init();
});
