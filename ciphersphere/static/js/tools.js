/* Lock, unlock, result, vault, sign-in and error pages.
   Every form also works without this file; here it gains drag and drop, the
   lock animation, a vault in this browser, and a guard against losing a key. */
(() => {
'use strict';
const { $, still, go, ring, inks } = UI;
const all = (q, r = document) => [...r.querySelectorAll(q)];
const onBlue = { ...inks, ground: '--blue' }, onKey = { ground: '--key', paper: '--key', film: '--key', inkA: '--on-key', inkB: '--on-key', over: '--on-key' };
let sheets = [], keyAtRisk = false;

/* ---------- Vault: IndexedDB in this browser. Locked files only, never keys. ---------- */
const vault = (() => {
  let db;
  const open = () => db ||= new Promise((ok, no) => {
    const r = indexedDB.open('ciphersphere', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('items', { keyPath: 'id' });
    r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
  });
  const run = async (mode, fn) => { const d = await open(); return new Promise((ok, no) => { const t = d.transaction('items', mode), r = fn(t.objectStore('items')); t.oncomplete = () => ok(r.result); t.onerror = t.onabort = () => no(t.error); }); };
  return { all: () => run('readonly', (s) => s.getAll()), get: (id) => run('readonly', (s) => s.get(id)), put: (v) => run('readwrite', (s) => s.put(v)), remove: (id) => run('readwrite', (s) => s.delete(id)) };
})();

const bytes = (a) => Uint8Array.from(atob(a.dataset.b64), (c) => c.charCodeAt(0));
/* Swap long data: links for blobs, which every browser downloads reliably. */
const payload = (page) => {
  const a = $('[data-payload]', page); if (!a) return null;
  a.dataset.b64 = a.href.split('base64,')[1]; a.href = URL.createObjectURL(new Blob([bytes(a)], { type: 'application/octet-stream' })); return a;
};
const save = (name, blob) => { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); };
const flash = (b, text) => { const was = b.dataset.was ||= b.textContent; b.textContent = text; UI.say(text); setTimeout(() => { b.textContent = was; }, 1800); };
const make = (canvas, opts) => { const s = new Sheet(canvas, opts); sheets.push(s); return s; };

/* ---------- Text box or file, whichever the visitor uses ---------- */
function fileBox(page, form) {
  const input = $('input[type=file]', form), text = $('[name=text]', form), box = $('.picked', form), zone = $('[data-drop]', form);
  const max = Number(form.dataset.max), err = $('[data-error=text]', form);
  const show = () => {
    const f = input.files[0]; box.hidden = !f; text.hidden = !!f; form.dispatchEvent(new Event('picked'));
    if (!f) return;
    $('strong', box).textContent = f.name; $('span', box).textContent = UI.size(f.size);
    err.textContent = f.size > max ? `That file is ${UI.size(f.size)}. The demo takes up to ${Math.floor(max / 1048576)} MB.` : f.size ? '' : 'That file is empty.';
  };
  const take = (files) => { const d = new DataTransfer(); d.items.add(files[0]); input.files = d.files; show(); };
  input.addEventListener('change', show);
  text.addEventListener('input', () => { err.textContent = ''; });
  $('[data-clear]', form).addEventListener('click', () => { input.value = ''; err.textContent = ''; show(); text.focus(); });
  let depth = 0; const over = (on) => zone.classList.toggle('over', on), hasFile = (e) => [...e.dataTransfer.types].includes('Files');
  page.addEventListener('dragenter', (e) => { if (hasFile(e)) { depth++; over(true); } });
  page.addEventListener('dragleave', () => { depth = Math.max(0, depth - 1); if (!depth) over(false); });
  page.addEventListener('dragover', (e) => { if (hasFile(e)) e.preventDefault(); });
  page.addEventListener('drop', (e) => { if (!hasFile(e)) return; e.preventDefault(); depth = 0; over(false); if (e.dataTransfer.files.length) take(e.dataTransfer.files); });
  if (input.files.length) show();
  return { input, text, take, file: () => input.files[0] };
}

/* Send a form, then print the next page over this one. Errors stay put, with everything still typed. */
function submitter(page, form, { ready, start, fail }) {
  const button = $('.go', form); let busy = false;
  form.addEventListener('submit', async (e) => {
    e.preventDefault(); if (busy) return;
    all('[data-error]', form).forEach((p) => { p.textContent = ''; });
    all('[aria-invalid]', form).forEach((i) => i.removeAttribute('aria-invalid'));
    const complain = (field, message) => {
      const p = $(`[data-error=${field}]`, form) || $('[data-error]', form); p.textContent = message;
      const input = $(`[name=${field}]`, form); if (!input) return;
      const d = input.closest('details'); if (d) d.open = true; input.setAttribute('aria-invalid', 'true'); if (!input.hidden) input.focus();
    };
    const early = ready(); if (early) { complain(...early); return; }
    busy = true; button.setAttribute('aria-busy', 'true'); const label = button.textContent; button.textContent = button.dataset.busy || 'Working…';
    const body = new FormData(form); if (!form.file?.files.length) body.delete('file'); else body.delete('text');
    const reset = async () => { await fail(); busy = false; button.removeAttribute('aria-busy'); button.textContent = label; };
    const moving = start();
    try {
      const res = await fetch(form.action, { method: 'POST', body, credentials: 'same-origin', signal: AbortSignal.timeout(45000) });
      const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
      if (!res.ok) {
        await moving; await reset();
        const problems = all('[data-error]', doc).filter((p) => p.textContent.trim());
        if (res.status === 401) { complain('text', problems[0]?.textContent || 'Your demo session has ended.'); const a = document.createElement('a'); a.href = '/login'; a.textContent = 'Start a new one'; $('[data-error=text]', form).append(' ', a); return; }
        if (!problems.length) complain('text', 'Something went wrong on our side. Try again in a moment.');
        problems.forEach((p) => complain(p.dataset.error, p.textContent.trim())); return;
      }
      await moving;
      const next = $('main', doc);
      await UI.swap(() => { sheets.forEach((s) => s.drop()); sheets = []; $('main').replaceChildren(...next.childNodes); document.title = doc.title; scrollTo(0, 0); boot(); });
      $('main h1')?.focus({ preventScroll: true });
    } catch { await reset(); complain('text', 'We couldn’t reach the server. Check your connection and try again.'); }
  });
}

const pages = {
  encrypt(page) {
    const form = $('form', page), box = fileBox(page, form), paper = $('.paper', page);
    let locking = false;
    const pad = () => parseFloat(getComputedStyle($('.wrap', page)).paddingLeft);
    const sheet = make($('canvas', page), {
      colours: onBlue, lens: $('.stage', page), rest: 0,
      layout(w, h) { const bw = w - 2 * pad(), bh = h - 56; return { box: [bw, bh], ha: [bw / 2, bh / 2], hb: [bw / 2, bh / 2], cell: w < 640 ? 5 : Math.max(7, Math.min(11, w / 200)) }; },
      draw(x, w, h) { if (locking) Sheet.type(x, box.file() ? [box.file().name.slice(0, 26)] : words(), w * .88, h * .74, .98); },
    });
    const words = () => { const p = box.text.value.trim().split(/\s+/).join(' ').slice(0, 90), n = p.length > 44 ? 3 : p.length > 18 ? 2 : 1, out = ['']; for (const s of p.split(' ')) { const l = out[out.length - 1]; if (l && (l + ' ' + s).length > p.length / n + 2 && out.length < n) out.push(s); else out[out.length - 1] = l ? l + ' ' + s : s; } return out.map((l) => l.slice(0, 40)); };
    Object.assign(sheet.s, { lock: 1, showB: 0 });
    /* The pattern waits on an empty sheet and clears away once there is something to read. */
    const calmPaper = () => gsap.to(sheet.o, { rest: box.text.value || box.file() ? 0 : .5, duration: still() ? 0 : .5, ease: 'power2.out' });
    box.text.addEventListener('input', calmPaper); form.addEventListener('picked', calmPaper); calmPaper();
    submitter(page, form, {
      ready() {
        const f = box.file();
        if (f && (f.size > Number(form.dataset.max) || !f.size)) return ['text', f.size ? `That file is ${UI.size(f.size)}. The demo takes up to ${Math.floor(form.dataset.max / 1048576)} MB.` : 'That file is empty.'];
        if (!f && !box.text.value.trim()) return ['text', 'Write something or choose a file first.'];
        const own = form.key.value.trim(); if (own && own.length < 12) return ['key', 'Use at least 12 characters, or leave it blank and we’ll make a strong one.'];
      },
      async start() {
        if (still() || !sheet.ok) return;
        locking = true; sheet.repaint();
        gsap.to(paper, { opacity: 0, duration: .25 }); gsap.to(sheet.o, { rest: 1, duration: .3 });
        Object.assign(sheet.s, { ax: 0, ay: 0, bx: 0, by: 0 });
        gsap.to(sheet.s, { showB: 1, duration: .3, delay: .2 });
        gsap.timeline({ delay: .25 }).to(sheet.s, { burst: 1, duration: .35, ease: 'power2.in' }).to(sheet.s, { burst: 0, duration: .6, ease: 'expo.out' });
        await go(sheet.s, { lock: 0, duration: .65, delay: .25, ease: 'power2.inOut' });
        go(sheet.s, { ax: -sheet.w * .14, bx: sheet.w * .14, by: 12, duration: .9 });
      },
      async fail() {
        if (!locking) return;
        await go(sheet.s, { ax: 0, bx: 0, by: 0, duration: .3 }); go(sheet.s, { lock: 1, showB: 0, duration: .4 });
        locking = false; sheet.repaint(); gsap.to(paper, { opacity: 1, duration: .25 }); calmPaper();
      },
    });
  },

  locked(page) {
    const key = $('[data-key]', page).dataset.key, state = $('.kp-state', page), warn = $('.warn', page), link = payload(page);
    let saved = false; keyAtRisk = true;
    const sheet = make($('canvas', page), {
      colours: onKey,
      layout(w, h) { return { box: [w * .9, h * .7], ha: [w, h], hb: [w * 1.4, h * 1.2], cell: w < 640 ? 7 : 9 }; },
      draw(x, w, h) { Sheet.type(x, ['SAVED'], w * .94, h * .9); },
    });
    Object.assign(sheet.s, { bx: (sheet.w || 500) * .4, by: 50, fade: 0 });
    const markSaved = (how) => {
      state.textContent = how; warn.hidden = true; if (saved) return; saved = true; keyAtRisk = false;
      go(sheet.s, { bx: 0, by: 0, duration: .9, ease: 'expo.inOut' }).then(() => { ring(sheet, 1.2); go(sheet.s, { lock: 1, duration: 1, ease: 'power2.out' }); });
    };
    all('[data-copy-key]', page).forEach((b) => b.addEventListener('click', async () => {
      if (await UI.copy(key)) markSaved('Copied. Paste it somewhere safe now, away from the file.');
      else { UI.select($('#the-key')); state.textContent = 'Your browser blocked copying. The key is selected: press Ctrl or Cmd and C.'; }
    }));
    $('[data-save-key]', page).addEventListener('click', () => { save('ciphersphere-key.txt', new Blob([key + '\n'], { type: 'text/plain' })); markSaved('Downloaded as ciphersphere-key.txt. Keep it away from the locked file.'); });
    $('[data-copy-data]', page)?.addEventListener('click', async (e) => { if (await UI.copy(link.dataset.b64)) flash(e.target, 'Copied'); else UI.select($('#the-data')); });
    $('[data-keep]', page).addEventListener('click', async (e) => {
      const b = e.target; if (b.disabled) return; b.disabled = true;
      try { await vault.put({ id: crypto.randomUUID(), label: page.dataset.label, file: link.download, algorithm: page.dataset.algorithm, size: Number(page.dataset.size), at: Date.now(), data: bytes(link) }); b.textContent = 'Kept in your vault'; UI.say('Kept in your vault'); }
      catch { b.disabled = false; flash(b, 'This browser won’t allow it. Download it instead.'); }
    });
    /* Any way out of this page passes through here while the key is unsaved. */
    let target = $('[data-leave]', page).href;
    const guard = (e) => {
      const a = e.target.closest('a[href]:not([download]), form[action$="/logout"] button'); if (!a || !keyAtRisk) return;
      e.preventDefault(); target = a.href || '/encrypt'; warn.hidden = false; warn.scrollIntoView({ block: 'center', behavior: still() ? 'auto' : 'smooth' });
      if (!still()) gsap.from(warn, { clipPath: 'inset(0 100% 0 0)', duration: .5, clearProps: 'clipPath' }); $('button', warn).focus({ preventScroll: true });
    };
    document.addEventListener('click', guard);
    $('[data-go]', page).addEventListener('click', () => { keyAtRisk = false; location.href = target; });
  },

  decrypt(page) {
    const form = $('form', page), box = fileBox(page, form), key = $('.keyfield', page), locked = $('.lockedfield', page);
    const wanted = location.hash.match(/^#item=([\w-]+)$/)?.[1];
    if (wanted) vault.get(wanted).then((v) => { if (v) { box.take([new File([v.data], v.file)]); form.key.focus(); } }, () => {});
    let moved = false;
    submitter(page, form, {
      ready() {
        if (box.file() && box.file().size > Number(form.dataset.max)) return ['text', 'That file is too big for the demo.'];
        if (!box.file() && !box.text.value.trim()) return ['text', 'Paste the locked text or choose a locked file first.'];
        if (!form.key.value.trim()) return ['key', 'Paste the key that was made when this was locked.'];
      },
      async start() {
        if (still()) return; moved = true;
        const a = locked.getBoundingClientRect(), b = key.getBoundingClientRect();
        gsap.set(key, { zIndex: 2, mixBlendMode: 'multiply' });
        await go(key, { x: a.left + a.width / 2 - b.left - b.width / 2, y: a.top - b.top, scaleX: a.width / b.width, duration: .6, ease: 'expo.inOut' });
      },
      async fail() {
        if (!moved) return; moved = false;
        await gsap.timeline().to(key, { x: '+=24', duration: .06, ease: 'none' }).to(key, { x: '-=40', duration: .08, ease: 'none' }).to(key, { x: '+=28', duration: .08, ease: 'none' }).to(key, { x: 0, y: 0, scaleX: 1, duration: .55, ease: 'expo.out' }).then();
        gsap.set(key, { clearProps: 'all' });
      },
    });
  },

  opened(page) {
    payload(page);
    $('[data-copy-text]', page)?.addEventListener('click', async (e) => { if (await UI.copy($('#the-text').textContent)) flash(e.target, 'Copied'); else UI.select($('#the-text')); });
  },

  async vault(page) {
    const list = $('.items', page), empty = $('.empty', page);
    let items; try { items = await vault.all(); } catch { empty.textContent = 'This browser won’t let us keep files, which is common in private windows. Download your locked files instead.'; return; }
    items.sort((a, b) => b.at - a.at);
    const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; };
    const refresh = () => { list.hidden = !list.children.length; empty.hidden = !!list.children.length; };
    for (const v of items) {
      const art = el('canvas', { width: 128, height: 128 }); art.setAttribute('aria-hidden', 'true');
      const del = el('button', { className: 'link', type: 'button', textContent: 'Delete' });
      const row = el('li', {}, art,
        el('div', {}, el('b', { textContent: v.label }), el('small', { textContent: `${v.algorithm}, ${UI.size(v.size)}, ${new Date(v.at).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}` })),
        el('div', { className: 'acts' }, el('a', { className: 'btn small', href: `${list.dataset.unlock}#item=${v.id}`, textContent: 'Unlock' }), el('button', { className: 'link', type: 'button', textContent: 'Download', onclick: () => save(v.file, new Blob([v.data])) }), del));
      all('.btn, .link', row).forEach((b) => b.setAttribute('aria-label', `${b.textContent} ${v.label}`));
      let armed; del.onclick = async () => {
        if (!armed) { del.textContent = 'Delete for good?'; del.setAttribute('aria-label', `Delete ${v.label} for good?`); armed = setTimeout(() => { armed = 0; del.textContent = 'Delete'; del.setAttribute('aria-label', `Delete ${v.label}`); }, 4000); return; }
        clearTimeout(armed); await vault.remove(v.id); await go(row, { opacity: 0, x: -40, duration: .3 }); row.remove(); refresh(); UI.say(`${v.label} deleted`); $('h1', page).tabIndex = -1; $('h1', page).focus();
      };
      list.append(row); stamp(art, v.id);
    }
    refresh();
  },
};

/* A small pattern for each vault item, drawn from its random record id. */
function stamp(canvas, id) {
  const x = canvas.getContext('2d'), n = 16, c = canvas.width / n; let h = 2166136261;
  for (const ch of id) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  const next = () => { h ^= h << 13; h ^= h >>> 17; h ^= h << 5; return (h >>> 0) / 4294967296; };
  const cx = next() * n, cy = next() * n, f = .5 + next() * .9; x.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--dot');
  for (let i = 0; i < n; i += 2) for (let j = 0; j < n; j += 2) { const flip = next() > .5; for (const [a, b] of flip ? [[0, 0], [1, 1]] : [[1, 0], [0, 1]]) { const px = i + a, py = j + b; x.beginPath(); x.arc((px + .5) * c, (py + .5) * c, c * (.36 + .22 * Math.sin(Math.hypot(px - cx, py - cy) * f)), 0, 7); x.fill(); } }
}

/* Sign-in and error pages: a message that lines itself up. */
function banner(canvas) {
  const text = canvas.dataset.message;
  const s = make(canvas, { colours: inks, lens: canvas.parentElement, rest: 1,
    layout(w, h) { return { box: [w * .9, h * .84], ha: [w, h], hb: [w * .45, h * .42], cell: w < 640 ? 6 : Math.max(9, Math.min(14, w / 160)) }; },
    draw(x, w, h) { Sheet.type(x, [text], w * .9, h * .8); } });
  if (!s.ok || still()) { s.s.lock = 1; s.s.showB = 0; return; }
  Object.assign(s.s, { bx: s.w, by: -s.h * .3 });
  go(s.s, { bx: 0, by: 0, duration: 1.3, ease: 'expo.inOut' }).then(() => { ring(s); go(s.s, { lock: 1, duration: 1.1, ease: 'power2.out' }); });
}

function boot() { const page = $('main [data-tool]'); if (page) pages[page.dataset.tool]?.(page); all('main canvas[data-message]').forEach(banner); }
addEventListener('beforeunload', (e) => { if (keyAtRisk) e.preventDefault(); });

/* Time left, shown on the button that ends the session. */
const end = $('.end-demo');
if (end) {
  const tick = () => { const m = Math.ceil((end.dataset.until * 1000 - Date.now()) / 60000); const s = document.createElement('small'); s.textContent = `(${m} min left)`; end.replaceChildren(m > 0 ? 'End demo' : 'Demo ended', ...(m > 0 ? [s] : [])); };
  tick(); setInterval(tick, 15000);
}
UI.fonts.then(boot);
})();
