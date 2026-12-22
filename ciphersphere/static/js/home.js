/* Home page: the draggable key, the live demo, and the scroll scenes. */
(() => {
'use strict';
const { $, still, go, ring, settle, inks: std } = UI;
gsap.registerPlugin(ScrollTrigger, SplitText);
UI.fonts.then(start);

function start() {
  /* ---------- Smooth scroll ---------- */
  let lenis = null;
  const smooth = () => {
    const want = !still() && matchMedia('(pointer:fine)').matches;
    if (want && !lenis) { lenis = new Lenis({ lerp: .13, anchors: { offset: -68 } }); lenis.on('scroll', ScrollTrigger.update); }
    if (!want && lenis) { lenis.destroy(); lenis = null; }
  };
  gsap.ticker.add((t) => lenis?.raf(t * 1000));

  const onBlue = { ...std, ground: '--blue' };

  /* ---------- Hero: the key you can drag ---------- */
  const key = $('#key'), keyLabel = $('#key-label');
  let home = [0, 0], held = false, solved = false, touched = false;
  const lines = (w) => w < 640 ? ['ONLY', 'YOU CAN', 'READ THIS'] : ['ONLY YOU CAN', 'READ THIS'];
  const hero = new Sheet($('#c-hero'), {
    colours: std, lens: $('.band'), rest: 1,
    layout(w, h) {
      const bw = w * .9, bh = h * .84, cell = w < 640 ? 7 : Math.max(9, Math.min(16, w / 150));
      return { box: [bw, bh], ha: [w, h], hb: [bw / 2, bh / 2], cell };
    },
    draw(x, w, h) { Sheet.type(x, lines(innerWidth), w * .94, h * .86); },
    onresize(g, w) {
      key.style.width = g.box[0] + 'px'; key.style.height = g.box[1] + 'px';
      home = [w * (w < 640 ? .3 : .34), g.box[1] * .1];
      if (!solved && !held && touched !== 'intro') { hero.s.bx = home[0]; hero.s.by = home[1]; }
    },
  });
  if (hero.ok) hero.resize();
  const seat = () => { key.style.transform = `translate(calc(-50% + ${hero.s?.bx || 0}px), calc(-50% + ${hero.s?.by || 0}px))`; };
  gsap.ticker.add(seat);
  const solve = async () => {
    solved = true; keyLabel.textContent = 'Lined up';
    await go(hero.s, { bx: 0, by: 0, duration: .32, overwrite: 'auto' });
    if (!solved) return;
    $('#key-live').textContent = 'Lined up. The message reads: Only you can read this.';
    ring(hero); go(hero.s, { lock: 1, duration: 1.3, ease: 'power2.out' });
  };
  const loosen = () => { if (!solved) return; solved = false; keyLabel.textContent = 'Drag the key'; $('#key-live').textContent = ''; go(hero.s, { lock: 0, duration: .45, ease: 'power2.out' }); };
  const goHome = () => { loosen(); return go(hero.s, { bx: home[0], by: home[1], duration: 1.1, overwrite: 'auto' }); };
  let from = null, moved = 0;
  key.addEventListener('pointerdown', (e) => { touched = true; intro?.kill(); gsap.killTweensOf(hero.s, 'bx,by,grow'); hero.s.grow = 1; held = true; moved = 0; from = [e.clientX - hero.s.bx, e.clientY - hero.s.by, e.clientX, e.clientY]; key.setPointerCapture(e.pointerId); });
  key.addEventListener('pointermove', (e) => {
    if (!held) return;
    moved = Math.max(moved, Math.hypot(e.clientX - from[2], e.clientY - from[3])); if (moved < 4) return;
    let x = e.clientX - from[0], y = e.clientY - from[1];
    if (e.pointerType === 'touch') y = x * home[1] / home[0]; // the page still scrolls vertically
    const far = Math.hypot(x, y);
    if (solved) { if (far > 46) loosen(); else return; }
    const lim = hero.w * .62; hero.s.bx = Math.max(-lim, Math.min(lim, x)); hero.s.by = Math.max(-hero.h * .6, Math.min(hero.h * .6, y));
    if (far < 26) solve();
  });
  const drop = () => { held = false; }; key.addEventListener('pointerup', drop); key.addEventListener('pointercancel', drop);
  key.addEventListener('click', () => { if (moved >= 4) return; touched = true; solved ? goHome() : solve(); });
  key.addEventListener('keydown', (e) => {
    const m = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key]; if (!m) return;
    e.preventDefault(); touched = true; intro?.kill(); if (solved) loosen();
    hero.s.bx += m[0] * 24; hero.s.by += m[1] * 24; if (Math.hypot(hero.s.bx, hero.s.by) < 26) solve();
  });

  /* ---------- Opening sequence ---------- */
  let intro = null;
  if (hero.ok && !still()) {
    touched = 'intro';
    Object.assign(hero.s, { grow: 0, bx: hero.w * 1.05, by: -hero.h * .5 }); keyLabel.textContent = 'The key';
    const split = SplitText.create('#h1', { type: 'lines', mask: 'lines', linesClass: 'ln' });
    intro = gsap.timeline({ onComplete: () => split.revert() })
      .to(hero.s, { grow: 1, duration: 1.5, ease: 'power2.inOut' }, 0)
      .from(split.lines, { yPercent: 115, duration: 1, stagger: .1 }, .15).add(() => split.revert(), 1.35)
      .to(hero.s, { bx: 0, by: 0, duration: 1.7, ease: 'expo.inOut' }, .7)
      .add(() => { solve(); }, 2.4)
      .add(() => { if (touched === 'intro') { touched = false; goHome(); } }, 5.4);
    intro.eventCallback('onInterrupt', () => split.revert());
  }

  /* ---------- Live demo ---------- */
  const words = $('#words'), status = $('#try-status');
  let sealed = null, busy = false, state = 'plain';
  /* The visitor writes on the sheet itself. A transparent textarea sits exactly over the
     canvas: same font, size, width and line height, so the browser and the shader wrap alike. */
  const LEAD = 1.02, ruler = document.createElement('canvas').getContext('2d');
  const wrapAt = (t, size, w) => {
    ruler.font = `700 ${size}px "Familjen Grotesk"`; const out = [''];
    for (const p of t.split(' ')) { const l = out[out.length - 1], n = l ? l + ' ' + p : p; if (l && ruler.measureText(n).width > w) out.push(p); else out[out.length - 1] = n; }
    return out.some((l) => ruler.measureText(l).width > w) ? null : out;
  };
  const setType = (w, h) => {
    const t = (words.value || words.placeholder).replace(/\s+/g, ' ');
    for (let size = Math.min(h / 1.25, 300); size > 14; size *= .965) { const l = wrapAt(t, size, w - 4); if (!l || l.length * size * LEAD > h) continue;
      let fit = w - 4, lines = l; // narrow the column until it would need another line, so no word is left alone
      for (let k = fit; k > w * .3; k -= w * .015) { const n = wrapAt(t, size, k); if (!n || n.length > l.length) break; fit = k; lines = n; }
      return { size, lines, width: fit + 4 }; }
    return { size: 14, lines: wrapAt(t, 14, w) || [t], width: w };
  };
  const pad = () => parseFloat(getComputedStyle($('.try-head')).paddingLeft);
  const demo = new Sheet($('#c-try'), {
    colours: onBlue, lens: $('.stage'), rest: 1,
    layout(w, h) { const bw = w - 2 * pad(), bh = h - 56; return { box: [bw, bh], ha: [bw / 2, bh / 2], hb: [bw / 2, bh / 2], cell: w < 640 ? 5 : Math.max(8, Math.min(12, w / 190)) }; },
    draw(x, w, h) {
      const tw = w * .9, { size, lines, width } = setType(tw, h * .8), lh = size * LEAD, top = (h - lh * lines.length) / 2;
      Object.assign(words.style, { width: width + 'px', height: Math.ceil(lh * lines.length) + 'px', fontSize: size + 'px', lineHeight: lh + 'px' });
      x.font = `700 ${size}px "Familjen Grotesk"`; x.textAlign = 'center'; x.textBaseline = 'alphabetic';
      const m = x.measureText('Hg'), asc = m.fontBoundingBoxAscent, base = (lh - asc - m.fontBoundingBoxDescent) / 2 + asc;
      if (words.value.trim()) lines.forEach((l, k) => x.fillText(l, w / 2, top + base + k * lh));
    },
    onresize() { if (state === 'sealed') Object.assign(demo.s, apart()); },
  });
  Object.assign(demo.s, { lock: 1, showB: 0 });
  const apart = () => { const k = demo.w < 640 ? .13 : .16; return { ax: -demo.w * k, bx: demo.w * k, by: 14, ay: -8 }; };
  const tell = (t, bad) => { status.textContent = t; status.classList.toggle('bad', !!bad); };
  words.addEventListener('input', () => {
    if (/\n/.test(words.value)) words.value = words.value.replace(/\n+/g, ' ');
    $('#words-err').textContent = ''; words.removeAttribute('aria-invalid'); demo.repaint();
    if (still() || !demo.ok) return;
    const { lines } = setType(demo.g.box[0] * .9, demo.g.box[1] * .8), size = parseFloat(words.style.fontSize); ruler.font = `700 ${size}px "Familjen Grotesk"`;
    demo.s.rx = ruler.measureText(lines[lines.length - 1]).width / 2; demo.s.ry = (lines.length - 1) * size * LEAD / 2;
    gsap.fromTo(demo.s, { rip: .001 }, { rip: 1, duration: 1.3, ease: 'power2.out', overwrite: 'auto', onComplete() { demo.s.rip = 0; } });
  });
  words.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); $('#bench').requestSubmit(); } });
  $('#bench').addEventListener('submit', async (e) => {
    e.preventDefault(); if (busy || state !== 'plain') return;
    if (!words.value.trim()) { $('#words-err').textContent = 'Type a few words first.'; words.setAttribute('aria-invalid', 'true'); words.focus(); return; }
    if (!window.crypto?.subtle) { $('#words-err').textContent = 'This browser only allows encryption on a secure page. Open this site over https.'; return; }
    busy = true; $('#seal').setAttribute('aria-busy', 'true'); tell('Locking…');
    const work = CSPH.seal(words.value);
    Object.assign(demo.s, { bx: demo.s.ax, by: demo.s.ay, wrong: 0 });
    go(demo.s, { showB: 1, duration: .3 });
    if (!still()) gsap.timeline().to(demo.s, { burst: 1, duration: .38, ease: 'power2.in' }).to(demo.s, { burst: 0, duration: .75, ease: 'expo.out' });
    const melt = go(demo.s, { lock: 0, duration: .7, ease: 'power2.inOut' });
    try { sealed = await work; } catch { tell('Encryption failed in this browser. Try again.', true); busy = false; $('#seal').removeAttribute('aria-busy'); go(demo.s, { lock: 1, showB: 0, duration: .4 }); return; }
    await melt; ring(demo, 1.1);
    go(demo.s, { ...apart(), duration: 1.1 });
    $('#seal').hidden = true; words.hidden = true; $('#after').hidden = false; $('#sealed').hidden = false; toStage(); $('#seal').removeAttribute('aria-busy');
    settle($('#out'), sealed.data); settle($('#out-key'), sealed.key);
    if (!still()) gsap.from('.slip', { clipPath: 'inset(0 0 100% 0)', duration: .8, stagger: .12, clearProps: 'clipPath' });
    state = 'sealed'; busy = false; tell('Locked. Two halves, both noise.'); $('#unlock').focus({ preventScroll: true }); ScrollTrigger.refresh();
  });
  /* Keep the pattern, its buttons and the two halves on screen together. */
  function toStage() { requestAnimationFrame(() => { const y = $('.stage').getBoundingClientRect().top + scrollY - 68; lenis ? (lenis.resize(), lenis.scrollTo(y, { duration: 1 })) : scrollTo({ top: y }); }); }
  const attempt = async (good) => {
    if (busy || !sealed) return; busy = true;
    const btn = good ? $('#unlock') : $('#wrong'); btn.setAttribute('aria-busy', 'true');
    if (state === 'open') { await go(demo.s, { lock: 0, duration: .35, ease: 'power2.out' }); await go(demo.s, { ...apart(), duration: .5 }); }
    tell(good ? 'Lining up your key…' : 'Lining up a different key…');
    demo.s.wrong = good ? 0 : 1;
    const test = CSPH.open(sealed.data, good ? sealed.key : CSPH.newKey()).then((t) => t, () => null);
    await go(demo.s, { ax: 0, ay: 0, bx: 0, by: 0, duration: .75, ease: 'expo.inOut' });
    const text = await test;
    if (text !== null) { state = 'open'; ring(demo, 1.1); tell('Unlocked: “' + text + '”'); await go(demo.s, { lock: 1, duration: .8, ease: 'power2.out' }); }
    else {
      state = 'sealed'; tell('Wrong key. Nothing was released. Check that you copied the whole key.', true);
      if (!still()) await gsap.timeline().to(demo.s, { bx: '+=26', duration: .06, ease: 'none' }).to(demo.s, { bx: '-=44', duration: .08, ease: 'none' }).to(demo.s, { bx: '+=30', duration: .08, ease: 'none' }).then();
      await go(demo.s, { ...apart(), duration: .7 }); demo.s.wrong = 0;
    }
    btn.removeAttribute('aria-busy'); busy = false;
  };
  $('#unlock').addEventListener('click', () => attempt(true));
  $('#wrong').addEventListener('click', () => attempt(false));
  $('#again').addEventListener('click', () => {
    if (busy) return; state = 'plain'; sealed = null; tell('Your words, readable by anyone.');
    $('#sealed').hidden = true; $('#after').hidden = true; $('#seal').hidden = false; words.hidden = false; words.focus({ preventScroll: true }); words.select();
    go(demo.s, { ax: 0, ay: 0, bx: 0, by: 0, duration: .6 }); go(demo.s, { lock: 1, showB: 0, duration: .7, ease: 'power2.out' }); ScrollTrigger.refresh();
  });

  /* ---------- How it works: scroll takes the file apart and puts it back ---------- */
  const caps = [...document.querySelectorAll('.cap')], steps = [...document.querySelectorAll('.steps li')];
  const how = new Sheet($('#c-how'), {
    colours: { ...std, ground: '--night' },
    layout(w, h) { const bh = Math.min(h * .82, 680), bw = Math.min(bh * .78, w * (w < 640 ? .38 : .42)); return { box: [bw, bh], ha: [bw / 2, bh / 2], hb: [bw / 2, bh / 2], cell: Math.max(4.5, bw / 58) }; },
    draw(x, w, h) { // a signed letter
      const m = w * .12; x.fillRect(m, h * .09, w * .42, h * .055); x.fillRect(m, h * .165, w * .27, h * .022);
      [.27, .32, .37, .42, .51, .56, .61].forEach((y, i) => x.fillRect(m, h * y, (w - 2 * m) * [1, .94, 1, .6, 1, .97, .42][i], h * .022));
      x.lineWidth = w * .022; x.lineCap = 'round'; x.beginPath(); x.moveTo(m, h * .83);
      x.bezierCurveTo(w * .22, h * .66, w * .3, h * .72, w * .24, h * .85); x.bezierCurveTo(w * .3, h * .74, w * .38, h * .74, w * .37, h * .82); x.bezierCurveTo(w * .42, h * .86, w * .46, h * .7, w * .6, h * .79); x.stroke();
      x.beginPath(); x.arc(w * .76, h * .8, w * .085, 0, 7); x.stroke(); x.beginPath(); x.arc(w * .76, h * .8, w * .045, 0, 7); x.fill();
    },
    onresize() { pose(story.p); },
  });
  const story = { p: 0 }, ease = gsap.parseEase('power2.inOut'), seg = (p, a, b) => ease(gsap.utils.clamp(0, 1, (p - a) / (b - a)));
  function pose(p) {
    if (!how?.g) return;
    const s = how.s, w = how.w, gap = Math.min(w * .27, how.g.box[0] * 1.05), out = seg(p, .3, .5) - seg(p, .68, .86);
    s.lock = 1 - seg(p, .1, .32) + seg(p, .84, .98); s.burst = Math.sin(Math.PI * seg(p, .1, .34)) * .5;
    s.showB = seg(p, .04, .12); s.ax = -gap * out; s.bx = gap * out; s.ay = 0; s.by = -Math.sin(Math.PI * out) * 26;
    s.rip = p > .85 && p < .995 ? (p - .85) / .145 : 0;
    caps.forEach((c, i) => { c.style.opacity = Math.max(0, out * 2 - 1); c.style.transform = `translate(-50%, 0) translate(${i ? s.bx : s.ax}px, ${how.g.box[1] / 2 + 12}px)`; });
    const cuts = [0, .32, .68, 1]; steps.forEach((l, i) => { l.style.setProperty('--p', gsap.utils.clamp(0, 1, (p - cuts[i]) / (cuts[i + 1] - cuts[i]))); l.classList.toggle('on', p >= cuts[i] && (p < cuts[i + 1] || i === 2)); });
  }
  let pin = null;
  const pinning = () => {
    pin?.kill(); pin = null; $('.how').classList.toggle('pinned', !still());
    if (still()) { story.p = .55; pose(.55); steps.forEach((l) => l.style.setProperty('--p', 1)); }
    else { pose(0); pin = ScrollTrigger.create({ trigger: '.pin', start: 'top top', end: '+=260%', pin: true, scrub: .6, animation: gsap.fromTo(story, { p: 0 }, { p: 1, ease: 'none', paused: true, onUpdate: () => pose(story.p) }) }); }
  };

  /* ---------- Two halves slide shut, and the closing pattern lines up ---------- */
  const last = new Sheet($('#c-last'), {
    colours: { ground: '--key', paper: '--key', film: '--key', inkA: '--on-key', inkB: '--on-key', over: '--on-key' }, lens: $('.last'), rest: 1,
    layout(w, h) { return { box: [w * .94, h * .7], ha: [w, h], hb: [w * 1.2, h], cell: w < 640 ? 7 : Math.max(9, w / 130) }; },
    draw(x, w, h) { Sheet.type(x, innerWidth < 640 ? ['KEEP', 'THE', 'KEY'] : ['KEEP', 'THE KEY'], w * .96, h * .92, .82); },
  });
  last.s.ay = last.s.by = -(last.h || 0) * .1;
  const extras = [];
  const scenes = () => {
    extras.splice(0).forEach((t) => { t.scrollTrigger?.kill(); t.revert?.(); t.kill(); });
    const y = -(last.h || 0) * .1;
    if (still()) { Object.assign(last.s, { bx: 0, by: y, lock: 1 }); return; }
    extras.push(gsap.from('.half.a', { xPercent: -38, ease: 'none', scrollTrigger: { trigger: '.halves', start: 'top 95%', end: 'top 35%', scrub: .5 } }));
    extras.push(gsap.from('.half.b', { xPercent: 60, ease: 'none', scrollTrigger: { trigger: '.halves', start: 'top 95%', end: 'top 35%', scrub: .5 } }));
    if (last.ok) extras.push(gsap.timeline({ scrollTrigger: { trigger: '.last', start: 'top 80%', end: 'top 5%', scrub: .5, onLeave: () => {} } })
      .fromTo(last.s, { bx: last.w * .7, by: y - 80, lock: 0 }, { bx: 0, by: y, ease: 'power2.out', duration: 1 }).to(last.s, { lock: 1, ease: 'none', duration: .7 }, .85));
  };

  UI.onEffects((off) => { if (off && intro?.isActive()) intro.progress(1); smooth(); pinning(); scenes(); ScrollTrigger.refresh(); });
  smooth(); pinning(); scenes();

}
})();
