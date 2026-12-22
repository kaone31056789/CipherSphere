/* Shared by every page: theme, effects switch, tweens, copying. */
window.UI = (() => {
  'use strict';
  const $ = (q, r = document) => r.querySelector(q), root = document.documentElement;
  const calm = matchMedia('(prefers-reduced-motion: reduce)');
  const store = { get(k) { try { return localStorage.getItem(k); } catch { return null; } }, set(k, v) { try { localStorage.setItem(k, v); } catch { /* applies to this page only */ } } };
  let paused = calm.matches || store.get('ciphersphere-effects') === 'paused';
  const listeners = [];
  gsap.defaults({ ease: 'expo.out' });
  gsap.ticker.lagSmoothing(0);
  gsap.ticker.add((t, dt) => Sheet.tick(dt / 1000));

  const still = () => paused;
  /* One tween helper: with effects off it lands on the end state at once. */
  const go = (target, vars) => still() ? (gsap.set(target, { ...vars, duration: 0, delay: 0, ease: 'none' }), Promise.resolve()) : gsap.to(target, vars).then();
  const ring = (s, d = 1.5) => still() ? (s.s.rip = 0) : (s.s.rx = s.s.ry = 0, gsap.fromTo(s.s, { rip: .001 }, { rip: 1, duration: d, ease: 'power2.out', overwrite: false, onComplete() { s.s.rip = 0; } }));
  const say = (t) => { const el = $('#live'); el.textContent = ''; requestAnimationFrame(() => { el.textContent = t; }); };
  const swap = (fn) => { if (!document.startViewTransition || still()) { fn(); return Promise.resolve(); } return document.startViewTransition(fn).updateCallbackDone; };
  const copy = async (text) => { try { await navigator.clipboard.writeText(text); return true; } catch { return false; } };
  const select = (el) => { const r = document.createRange(); r.selectNodeContents(el); getSelection().removeAllRanges(); getSelection().addRange(r); };
  const size = (n) => n < 1024 ? n + ' bytes' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
  /* Random characters settling into the real output. */
  const settle = (el, text) => {
    if (still()) { el.textContent = text; return; }
    const set = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghkmnpqrstuvwxyz23456789+/', o = { n: 0 };
    gsap.to(o, { n: text.length, duration: .9, ease: 'power2.inOut', onUpdate() { const k = Math.floor(o.n); el.textContent = text.slice(0, k) + Array.from(text.slice(k), () => set[Math.random() * set.length | 0]).join(''); }, onComplete() { el.textContent = text; } });
  };

  const dark = () => root.dataset.theme === 'dark';
  const label = () => { $('#theme span').textContent = dark() ? 'Light' : 'Dark'; $('#theme').setAttribute('aria-label', 'Switch to ' + (dark() ? 'light' : 'dark') + ' theme'); };
  $('#theme').addEventListener('click', () => swap(() => { root.dataset.theme = dark() ? 'light' : 'dark'; store.set('ciphersphere-theme', root.dataset.theme); label(); Sheet.recolour(); Sheet.tick(0); }));
  label();

  const setFx = () => {
    Sheet.pause(paused); root.classList.toggle('still', paused);
    const b = $('#fx'), t = paused ? 'Resume effects' : 'Pause effects';
    b.setAttribute('aria-pressed', paused); b.setAttribute('aria-label', t); $('span', b).textContent = t;
  };
  const toggle = (v) => { paused = v; setFx(); listeners.forEach((f) => f(paused)); };
  $('#fx').addEventListener('click', () => { toggle(!paused); store.set('ciphersphere-effects', paused ? 'paused' : 'running'); });
  calm.addEventListener('change', () => toggle(calm.matches));
  setFx();

  const fonts = document.fonts.load('700 100px "Familjen Grotesk"').catch(() => {});
  return { $, still, go, ring, say, swap, copy, select, size, settle, onEffects: (f) => listeners.push(f), fonts,
    inks: { ground: '--paper', paper: '--paper', film: '--key-pale', inkA: '--dot', inkB: '--key', over: '--over' } };
})();
