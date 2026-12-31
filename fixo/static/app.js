'use strict';
{
const $ = id => document.getElementById(id);
let jobId = null, timer = null, auditFiles = [], source = 'zip', siteFiles = [], siteName = '', rules = null, connText = '', stage = 'form', lastJob = null, readOnly = false;
const open = new Set();
const AREAS = { technical: 'Technical', content: 'Content and on-page', offpage: 'Authority (off-page)', local: 'Local and entity' };
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

// Every call carries the Fixo header (blocks cross-site requests); an expired sign-in goes back to the sign-in page.
async function api(url, opts = {}) {
  opts.headers = Object.assign({'X-Fixo-Request': '1'}, opts.headers || {});
  opts.credentials = 'same-origin';
  const r = await fetch(url, opts);
  if (r.status === 401) { window.location.href = '/login'; throw new Error('Signed out'); }
  return r;
}

function setStage(s) {
  stage = s;
  const labels = ['Connect your site', 'Give Fixo the audit', 'Review the fixes'];
  const cur = s === 'form' ? 0 : 2;
  $('steps').innerHTML = labels.map((l, i) => i < cur || (s === 'done')
    ? `<span class="done"><b>✓</b>${l}</span>`
    : `<span class="${i === cur ? 'now' : ''}"><b>${i + 1}</b>${l}</span>`).join('');
  $('form').classList.toggle('hide', s !== 'form');
  $('donesteps').classList.toggle('hide', s === 'form');
  if (s === 'form') { $('progress').classList.add('hide'); $('results').classList.add('hide'); $('notes').classList.add('hide'); $('plan').classList.add('hide'); $('warning').classList.add('hide'); }
}
setStage('form');

api('/api/config').then(r => r.json()).then(c => {
  if (c.user && c.hosted) { $('whoami').textContent = c.user; $('signout').classList.remove('hide'); }
  if (c.read_only) { $('dryrun').checked = true; $('dryrun').disabled = true; $('robanner').classList.remove('hide'); }
  rules = c.upload;
  if (!c.web_research) { $('web').checked = false; $('webrow').classList.add('hide'); }
  if (!c.allow_local) return;
  $('localrow').classList.remove('hide');
  $('project').value = c.default_project || '';
  $('uselocal').onchange = () => {
    $('project').classList.toggle('hide', !$('uselocal').checked);
    showSource();
  };
}).catch(() => {});

$('signout').onclick = async () => {
  try { await api('/api/logout', { method: 'POST' }); } catch (e) {}
  window.location.href = '/login';
};

function showSource() {
  source = document.querySelector('input[name="source"]:checked').value;
  const login = source === 'server' && !$('uselocal').checked;
  ['remotefields', 'loginnote', 'advanced'].forEach(id => $(id).classList.toggle('hide', !login));
  $('zipfields').classList.toggle('hide', source !== 'zip');
  $('dryrow').classList.toggle('hide', source !== 'server');
  const tech = $('scope').querySelector('[value="technical"]');
  tech.disabled = source === 'url';  // technical fixes need the code
  tech.checked = source !== 'url' && tech.dataset.off !== '1';
}
$('source').onchange = () => {
  if (document.querySelector('input[name="source"]:checked').value !== 'server') $('uselocal').checked = false;
  $('project').classList.toggle('hide', !$('uselocal').checked);
  showSource();
};
$('scope').onchange = e => {
  if (e.target.value === 'technical') e.target.dataset.off = e.target.checked ? '' : '1';
  $('factsrow').classList.toggle('hide', !scopes().some(s => s !== 'technical'));
};
const scopes = () => [...$('scope').querySelectorAll('input:checked')].map(i => i.value);

showSource();

/* ---- Website files from this computer. The browser drops what Fixo doesn't need, then packs the rest into one ZIP. ---- */
const skipDir = d => rules.skip_dirs.includes(d) || d === '__MACOSX';
function wanted(path) {
  const parts = path.split('/'), name = parts.pop(), low = name.toLowerCase(), dot = low.lastIndexOf('.');
  if (parts.some(skipDir)) return false;
  if (rules.secret_names.includes(low) || low.startsWith('.env') || low.includes('wp-config') || rules.secret_ends.some(e => low.endsWith(e))) return false;
  return rules.names.includes(name) || (dot > 0 && rules.exts.includes(low.slice(dot)));
}
function setSite(items) {  // items: [{path, file}]
  $('formerr').textContent = '';
  const all = items.length, zips = items.filter(i => /\.zip$/i.test(i.path));
  let msg = '';
  siteFiles = []; siteName = '';
  if (all === 1 && zips.length) { siteFiles = items; siteName = items[0].path; }
  else {
    const good = items.filter(i => wanted(i.path) && i.file.size <= rules.max_file);
    const seen = new Set(), twice = good.find(i => seen.size === seen.add(i.path).size);
    if (zips.length && !items.some(i => i.path.includes('/'))) msg = 'Add one ZIP by itself, or files without a ZIP.';
    else if (twice) msg = `Two files are both called ${twice.path}. Choose the folder that holds them instead, so Fixo knows which is which.`;
    else if (all && !good.length) msg = 'No website code files were found there.';
    else if (good.length > rules.max_files || good.reduce((t, i) => t + i.file.size, 0) > rules.max_total) msg = 'That is too much to analyse in one go. Choose only the folder that holds the website\'s code, for example the theme folder.';
    else {
      siteFiles = good;
      const tops = new Set(good.map(i => i.path.includes('/') ? i.path.split('/')[0] : ''));
      siteName = tops.size === 1 && !tops.has('') ? [...tops][0] : good.length === 1 ? good[0].path : `${good.length} files`;
    }
  }
  const n = siteFiles.length, left = all - n;
  $('sitedrop').classList.toggle('has', !!n);
  $('sitepicked').innerHTML = n ? `<b>${esc(siteName)}</b>${siteFiles[0].path === siteName ? '' : ` · ${n} code file${n === 1 ? '' : 's'}`}${left ? ` · ${left} other${left === 1 ? '' : 's'} left on your computer` : ''}` : '<b>Drop the website folder, files or ZIP here</b>';
  if (msg) $('formerr').textContent = msg;
  if (msg) $('sitepicked').innerHTML = `<span class="err">${esc(msg)}</span>`;
}
const fromInput = el => { if (el.files.length) setSite([...el.files].map(f => ({ path: f.webkitRelativePath || f.name, file: f }))); el.value = ''; };
$('pickfolder').onclick = () => $('sitefolder').click();
$('pickfiles').onclick = () => $('sitefiles').click();
$('sitefolder').onchange = () => fromInput($('sitefolder'));
$('sitefiles').onchange = () => fromInput($('sitefiles'));
['dragover', 'dragenter'].forEach(e => $('sitedrop').addEventListener(e, ev => { ev.preventDefault(); $('sitedrop').classList.add('over'); }));
['dragleave', 'drop'].forEach(e => $('sitedrop').addEventListener(e, ev => { ev.preventDefault(); $('sitedrop').classList.remove('over'); }));
$('sitedrop').addEventListener('drop', async ev => {
  const entries = [...ev.dataTransfer.items].map(i => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean), out = [];
  const walk = async (entry, prefix) => {
    const path = prefix + entry.name;
    if (entry.isFile) { out.push({ path, file: await new Promise((ok, no) => entry.file(ok, no)) }); return; }
    if (skipDir(entry.name)) return;
    const reader = entry.createReader();
    for (;;) {  // the browser hands over a folder in batches
      const batch = await new Promise((ok, no) => reader.readEntries(ok, no));
      if (!batch.length) break;
      for (const e of batch) await walk(e, path + '/');
    }
  };
  try { for (const e of entries) await walk(e, ''); setSite(out); } catch (e) { $('formerr').textContent = 'Those files could not be read. Use Choose folder instead.'; }
});

const CRC = Uint32Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xEDB88320 ^ (n >>> 1) : n >>> 1; return n >>> 0; });
function crc32(b) { let c = ~0; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 255] ^ (c >>> 8); return ~c >>> 0; }
async function packZip(items) {  // a plain ZIP without compression
  const body = [], index = [], text = new TextEncoder();
  let at = 0, indexSize = 0;
  const head = (len, fields) => { const v = new DataView(new ArrayBuffer(len)); fields.forEach(([o, s, x]) => s === 2 ? v.setUint16(o, x, true) : v.setUint32(o, x, true)); return new Uint8Array(v.buffer); };
  for (const { path, file } of items) {
    const name = text.encode(path), data = new Uint8Array(await file.arrayBuffer().catch(() => { throw new Error(`${path} could not be read. If it was changed or moved, choose the files again.`); })), crc = crc32(data), n = data.length;
    // 0x800: names are UTF-8. 0x21: 1 Jan 1980, the earliest date a ZIP can hold.
    body.push(head(30, [[0, 4, 0x04034b50], [4, 2, 20], [6, 2, 0x800], [12, 2, 0x21], [14, 4, crc], [18, 4, n], [22, 4, n], [26, 2, name.length]]), name, data);
    index.push(head(46, [[0, 4, 0x02014b50], [4, 2, 20], [6, 2, 20], [8, 2, 0x800], [14, 2, 0x21], [16, 4, crc], [20, 4, n], [24, 4, n], [28, 2, name.length], [42, 4, at]]), name);
    at += 30 + name.length + n; indexSize += 46 + name.length;
  }
  const end = head(22, [[0, 4, 0x06054b50], [8, 2, items.length], [10, 2, items.length], [12, 4, indexSize], [16, 4, at]]);
  return new Blob([...body, ...index, end], { type: 'application/zip' });
}

const drop = $('drop'), pdf = $('pdf');
drop.onclick = () => pdf.click();
drop.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pdf.click(); } };
pdf.onchange = () => setFiles(pdf.files);
['dragover','dragenter'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add('over'); }));
['dragleave','drop'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', ev => setFiles(ev.dataTransfer.files));
function setFiles(list) {
  auditFiles = [...(list || [])].slice(0, 10);
  const n = auditFiles.length, size = auditFiles.reduce((t, f) => t + f.size, 0) / 1048576;
  drop.classList.toggle('has', !!n);
  drop.innerHTML = n ? `<b>${auditFiles.map(f => esc(f.name)).join(', ')}</b> · ${size.toFixed(1)} MB · click to change` : '<b>Drop the audit files here</b> or click to choose';
}

$('form').onsubmit = async ev => {
  ev.preventDefault();
  $('formerr').textContent = '';
  const fd = new FormData();
  if (source === 'zip' && !siteFiles.length) { $('formerr').textContent = 'Choose the website folder, files or ZIP from your computer first.'; return; }
  const local = $('uselocal').checked, site = $('website').value.trim();
  const src = local ? 'folder' : source;
  fd.append('source', src);
  fd.append('website', site);
  fd.append('scope', scopes().join(','));
  fd.append('facts', $('facts').value);
  fd.append('web', $('web').checked ? '1' : '');
  fd.append('project', $('project').value);
  fd.append('protocol', $('protocol').value);
  if (src === 'server') {
  fd.append('host', $('host').value);
  fd.append('port', $('port').value);
  fd.append('user', $('user').value);
  fd.append('password', $('password').value);
  fd.append('host_key', $('hostkey').value);
  }
  fd.append('remote_root', $('root').value);
  fd.append('text', $('text').value);
  fd.append('instructions', $('instr').value);
  fd.append('dry_run', $('dryrun').checked && src !== 'zip' ? '1' : '');
  auditFiles.forEach(f => fd.append('audit_files', f));
  $('go').disabled = true; $('go').textContent = src === 'zip' ? 'Uploading…' : 'Connecting…';
  try {
    if (src === 'zip') {
      const ready = siteFiles.length === 1 && /\.zip$/i.test(siteFiles[0].path);
      const packed = ready ? siteFiles[0].file : await packZip(siteFiles);
      fd.append('code_zip', packed, ready ? siteName : `${siteName}.zip`);
    }
    const r = await api('/api/jobs', { method: 'POST', body: fd });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.detail || 'Something went wrong. Check the login details and try again.');
    $('password').value = '';
    jobId = j.id;
    connText = local ? 'Folder on this computer' : { server: 'Login kept for this audit only', zip: 'Working on a temporary copy, no hosting login used', url: 'Plan only: no code connected' }[src];
    $('connsub').textContent = connText;
    $('connline').textContent = local ? `Using folder ${$('project').value}` : { server: `Connected to ${$('host').value.trim()}`, zip: `Using ${siteName} from your computer`, url: `Website ${site}` }[src];
    const parts = [...auditFiles.map(f => f.name), $('text').value.trim() && 'pasted audit text'].filter(Boolean);
    $('audline').textContent = parts.length ? `Audit added: ${parts.join(' + ')}` : $('instr').value.trim() ? 'Request added' : 'No audit: Fixo reviews the site itself';
    const note = $('instr').value.trim();
    $('audsub').textContent = note ? `Your note: "${note.length > 90 ? note.slice(0, 90) + '…' : note}"` : 'Working on: ' + scopes().map(s => AREAS[s]).join(', ');
    open.clear();
    $('bulknote').textContent = '';
    setStage('review');
    $('progress').classList.remove('hide');
    poll(); timer = setInterval(poll, 1500);
  } catch (e) { $('formerr').textContent = e.message; }
  $('go').disabled = false; $('go').textContent = 'Find the fixes';
};

$('again').onclick = () => {
  clearInterval(timer);
  if (jobId) api(`/api/jobs/${encodeURIComponent(jobId)}`, { method: 'DELETE' }).catch(() => {});
  jobId = null; lastJob = null;
  setStage('form'); window.scrollTo({ top: 0 });
};
$('approveall').onclick = async () => {
  $('approveall').disabled = true;
  const r = await api(`/api/jobs/${encodeURIComponent(jobId)}/approve-all`, { method: 'POST' });
  const j = await r.json().catch(() => ({}));
  $('bulknote').textContent = j.needs_review ? `${j.needs_review} flagged fix${j.needs_review === 1 ? '' : 'es'} still need their own check and Yes.` : '';
  poll();
};
$('fixed').onclick = () => { if (jobId) window.location.href = `/api/jobs/${encodeURIComponent(jobId)}/fixed.zip`; };
$('plandl').onclick = () => { if (jobId) window.location.href = `/api/jobs/${encodeURIComponent(jobId)}/plan.md`; };
$('backup').onclick = () => { if (jobId) window.location.href = `/api/jobs/${encodeURIComponent(jobId)}/backup.zip`; };

async function decide(id, decision, btn, confirm) {
  if (btn) btn.disabled = true;
  $('bulknote').textContent = '';
  await api(`/api/jobs/${encodeURIComponent(jobId)}/fixes/${encodeURIComponent(id)}`, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ decision, confirm: !!confirm }) });
  poll();
}

$('fixes').addEventListener('click', e => {
  const t = e.target.closest('[data-toggle]');
  if (t) { const id = t.dataset.toggle; open.has(id) ? open.delete(id) : open.add(id); if (lastJob) render(lastJob); return; }
  const b = e.target.closest('[data-decide]');
  if (b) decide(b.dataset.id, b.dataset.decide, b, b.dataset.confirm === '1');
});

$('actions').addEventListener('click', async e => {
  const t = e.target.closest('[data-toggle]');
  if (t) { const id = t.dataset.toggle; open.has(id) ? open.delete(id) : open.add(id); if (lastJob) render(lastJob); return; }
  const c = e.target.closest('[data-copy]');
  if (c) {
    const a = lastJob.actions.find(x => x.id === c.dataset.copy);
    try { await navigator.clipboard.writeText(a.draft); c.textContent = 'Copied'; } catch (err) { c.textContent = 'Select the text to copy it'; }
    return;
  }
  const m = e.target.closest('[data-mark]');
  if (m) {
    m.disabled = true;
    await api(`/api/jobs/${encodeURIComponent(jobId)}/plan/${encodeURIComponent(m.dataset.id)}`, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ status: m.dataset.mark }) });
    poll();
  }
});

async function poll() {
  if (!jobId) return;
  const r = await api(`/api/jobs/${encodeURIComponent(jobId)}`).catch(() => null);
  if (!r || !r.ok) return;
  lastJob = await r.json();
  render(lastJob);
}

function diffHtml(d) {
  return String(d || '').split('\n').filter(l => !l.startsWith('+++') && !l.startsWith('---')).map(l => {
    const c = l.startsWith('+') ? 'add' : l.startsWith('-') ? 'del' : l.startsWith('@@') ? 'hunk' : 'ctx';
    return `<span class="${c}">${esc(l)}</span>`;
  }).join('');
}

function render(j) {
  const working = j.status === 'working', failed = j.status === 'error';
  readOnly = !!j.read_only;
  $('robanner').classList.toggle('hide', !readOnly);
  if (!working) clearInterval(timer);
  $('progress').classList.toggle('hide', !(working || failed));
  $('spin').classList.toggle('hide', !working);
  $('statustext').textContent = working ? (j.source === 'url' ? 'Researching the website…' : 'Reading the audit and checking the site…') : 'Something went wrong';
  $('statussub').textContent = working ? `${j.proposals.length} fixes and ${j.actions.length} plan items so far.${readOnly || !j.proposals.length ? '' : ' You can start saying Yes as they appear.'}` : (j.error || '');
  $('log').textContent = j.logs.slice(-15).join('\n') + (j.error ? '\n\n' + j.error : '');
  $('connsub').textContent = connText + (j.source === 'zip' && j.pulled ? ` · ${j.pulled.files} file${j.pulled.files === 1 ? '' : 's'} read` : '') + (j.stack.length ? ` · built with ${j.stack.join(', ')}` : '') + (j.host_key ? ` · server fingerprint ${j.host_key}` : '');
  $('warning').textContent = j.warning || '';
  $('warning').classList.toggle('hide', !j.warning);
  $('resultsub').textContent = j.source === 'zip' ? 'Say Yes to the fixes you want, then download the fixed files. Upload them to the same folders on your hosting, or for React and similar projects, build and deploy them.' : 'Nothing changes on the live site until you say Yes. Undo takes the change back.';
  $('fixed').classList.toggle('hide', !(j.source === 'zip' && j.proposals.some(p => p.status === 'applied')));

  const props = j.proposals;
  const noCode = j.source === 'url' || (j.scope.length === 1 && j.scope[0] === 'offpage');
  $('results').classList.toggle('hide', !props.length && (noCode || working || failed));
  const pend = props.filter(p => p.status === 'pending' || p.status === 'failed').length;
  $('counts').textContent = !props.length ? 'No code fixes needed' : readOnly ? `${props.length} fix${props.length === 1 ? '' : 'es'} found (preview only)` : pend ? `${pend} fix${pend === 1 ? '' : 'es'} waiting for you` : 'All fixes decided';
  $('summary').textContent = working || noCode ? '' : (j.summary || '');
  $('plansummary').textContent = working || !noCode ? '' : (j.summary || '');
  const lowRisk = props.filter(p => p.status === 'pending' && p.risk === 'ok').length;
  $('approveall').classList.toggle('hide', readOnly);
  $('approveall').disabled = lowRisk === 0 || working;
  $('backup').classList.toggle('hide', !(j.history || []).some(h => h.result === 'applied'));
  $('history').textContent = (j.history || []).map(h => `${h.time}  ${h.user}  ${h.action.toUpperCase()}  ${h.fix}  ${h.file}  → ${h.result}`).join('\n') || 'No changes yet.';
  if (!readOnly && !working && !failed && props.length && pend === 0 && !j.actions.some(a => a.status === 'todo')) setStage('done'); else if (stage !== 'form') setStage('review');

  $('fixes').innerHTML = props.map(p => {
    const isOpen = open.has(p.id);
    const flagged = p.risk === 'review';
    const id = esc(p.id);
    const yesBtn = label => flagged
      ? `<button data-toggle="${id}">${isOpen ? 'Hide' : 'Check first'}</button>`
      : `<button data-decide="yes" data-id="${id}">${label}</button>`;
    let acts;
    if (readOnly) acts = `<span class="state">Preview</span>`;
    else if (p.status === 'pending') acts = `${yesBtn('Yes')}<button class="no" data-decide="no" data-id="${id}">No</button>`;
    else if (p.status === 'failed') acts = `<span class="state failed">Didn't apply</span>${yesBtn('Try again')}<button class="no" data-decide="no" data-id="${id}">No</button>`;
    else if (p.status === 'applied') acts = `<span class="state applied">Applied</span><button class="link" data-decide="undo" data-id="${id}">Undo</button>`;
    else acts = `<span class="state">Skipped</span><button class="link" data-decide="yes" data-id="${id}"${flagged ? ' data-confirm="1"' : ''}>Apply after all</button>`;
    const warn = flagged ? `<div class="risk"><b>Look closely before saying Yes.</b> This change:<ul>${(p.risk_reasons || []).map(r => `<li>${esc(r)}</li>`).join('')}</ul></div>` : '';
    const confirmBtn = flagged && !readOnly && (p.status === 'pending' || p.status === 'failed')
      ? `<button data-decide="yes" data-confirm="1" data-id="${id}">I've checked it. Apply this change</button>` : '';
    return `<div class="fix ${esc(p.status)}">
      <div class="row">
        <span class="dot ${esc(p.severity)}" title="${esc(p.severity)} priority"></span>
        <div class="grow"><h3>${esc(p.title)}${flagged ? '<span class="flag">needs a closer look</span>' : ''}</h3>
          <div class="where">${esc(p.file)} · ${esc(AREAS[p.kind] || 'Technical')} · ${esc(p.severity)} priority${p.action === 'create' ? ' · new file' : ''}
            <button class="link" data-toggle="${id}">${isOpen ? 'Hide change' : 'See change'}</button></div></div>
        <div class="btns">${acts}</div>
      </div>
      ${p.error ? `<div class="ferr">${esc(p.error)}</div>` : ''}
      ${isOpen ? `<div class="more">
        ${warn}
        <p><b>Audit said:</b> ${esc(p.audit_finding)}</p>
        <p><b>Why this fixes it:</b> ${esc(p.explanation)}</p>
        <pre class="diff">${diffHtml(p.diff)}</pre>${confirmBtn}</div>` : ''}
    </div>`;
  }).join('');

  renderPlan(j, working, noCode);

  $('notes').classList.toggle('hide', !j.notes.length);
  $('notes').innerHTML = j.notes.length ? `<h2>Needs a human (${j.notes.length})</h2><ul>` +
    j.notes.map(n => `<li>${esc(n.title)}. <span>${esc(n.reason)}</span></li>`).join('') + '</ul>' : '';
}
function renderPlan(j, working, noCode) {
  const todo = j.actions.filter(a => a.status === 'todo').length;
  $('plan').classList.toggle('hide', !j.actions.length && !(noCode && j.status === 'ready'));
  $('plancount').textContent = !j.actions.length ? 'No plan items' : todo ? `Your SEO plan: ${todo} to do` : 'Your SEO plan is done';
  $('plandl').classList.toggle('hide', !j.actions.length || working);
  const rank = { high: 0, medium: 1, low: 2 };
  $('actions').innerHTML = ['content', 'offpage', 'local', 'technical'].map(area => {
    const items = j.actions.filter(a => a.area === area).sort((x, y) => rank[x.priority] - rank[y.priority]);
    if (!items.length) return '';
    return `<h3 class="area">${esc(area === 'technical' ? 'Technical follow-up' : AREAS[area])}</h3>` + items.map(a => {
      const id = esc(a.id), isOpen = open.has(a.id), done = a.status !== 'todo';
      return `<div class="fix ${done ? 'done' : ''}">
        <div class="row">
          <span class="dot ${esc(a.priority)}" title="${esc(a.priority)} priority"></span>
          <div class="grow"><h3>${esc(a.title)}${a.draft.includes('[NEEDS:') ? '<span class="flag">needs a fact from you</span>' : ''}</h3>
            <div class="where">${esc(a.where)} · ${esc(a.priority)} priority
              <button class="link" data-toggle="${id}">${isOpen ? 'Hide' : a.draft ? 'Steps and draft' : 'Steps'}</button></div></div>
          <div class="btns">${done ? `<span class="state ${a.status === 'done' ? 'applied' : ''}">${a.status === 'done' ? 'Done' : 'Skipped'}</span><button class="link" data-mark="todo" data-id="${id}">Reopen</button>`
            : `<button class="outline" data-mark="done" data-id="${id}">Done</button><button class="no" data-mark="skipped" data-id="${id}">Skip</button>`}</div>
        </div>
        ${isOpen ? `<div class="more"><p><b>Why:</b> ${esc(a.why)}</p>
          ${a.steps.length ? `<ol>${a.steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol>` : ''}
          ${a.draft ? `<div class="draft">${esc(a.draft)}</div><button class="outline" data-copy="${id}">Copy draft</button>` : ''}
          ${a.sources.length ? `<p class="src" style="margin-top:10px"><b>Seen at:</b> ${a.sources.map(u => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join(', ')}</p>` : ''}</div>` : ''}
      </div>`;
    }).join('');
  }).join('');
}
}
