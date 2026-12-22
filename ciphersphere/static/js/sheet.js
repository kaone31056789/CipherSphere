/* Sheet: visual cryptography in one fragment shader.
   Sheet A (the ciphertext) and sheet B (the key) are random dot patterns.
   Each is noise alone. Line them up and the cells that carry the message
   fill in completely, while every other cell stays half empty.
   Offsets are in CSS pixels from the centre of the canvas. */
(() => {
  'use strict';
  const VERT = `#version 300 es
  void main(){ vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2); gl_Position=vec4(p*2.-1.,0,1); }`;

  const FRAG = `#version 300 es
  precision highp float; precision highp int;
  uniform vec2 R,a,b,ha,hb,box,ptr,rc;
  uniform float D,T,cell,lock,grow,wrong,burst,showB,pa,rip,fade,rest;
  uniform vec3 ground,paper,film,inkA,inkB,over;
  uniform sampler2D M;
  out vec4 o;

  float h(ivec2 c,int s){
    uint x=uint(c.x+4096)*1597334677u ^ uint(c.y+4096)*3812015801u ^ uint(s)*2798796415u;
    x^=x>>15; x*=2246822519u; x^=x>>13; x*=3266489917u; x^=x>>16;
    return float(x)/4294967295.;
  }
  float n(vec2 p){ ivec2 i=ivec2(floor(p)); vec2 f=fract(p); f=f*f*(3.-2.*f);
    return mix(mix(h(i,9),h(i+ivec2(1,0),9),f.x),mix(h(i+ivec2(0,1),9),h(i+ivec2(1),9),f.x),f.y); }
  float msg(vec2 q){ vec2 u=q/box+.5; if(any(lessThan(u,vec2(0)))||any(greaterThan(u,vec2(1)))) return 0.; return texture(M,u).r; }
  float sd(vec2 q,vec2 s){ vec2 d=abs(q)-s; return length(max(d,0.))+min(max(d.x,d.y),0.); }

  // Guilloche swell, as on the lining of a bank envelope.
  float tint(vec2 p,float t){
    float r=length(p-vec2(sin(t*.21)*180.,cos(t*.17)*90.));
    float w=sin(r*.028-t*.9+sin(atan(p.y,p.x)*7.)*1.6*smoothstep(60.,620.,r));
    float v=sin(p.x*.013+sin(p.y*.019+t*.35)*2.3);
    return w*.5+v*.5;
  }
  float dots(vec2 q,bool key,float L,float extra,float g){
    vec2 k=q/cell; ivec2 c=ivec2(floor(k)); vec2 f=fract(k)*2.; ivec2 s=ivec2(floor(f));
    bool bit=h(c,1)>.5;
    float m=step(.5,msg((vec2(c)+.5)*cell));
    if(key){ if(m>.5) bit=!bit; if(h(c,5)<wrong) bit=h(c,7)>.5; }
    bool on=(((s.x+s.y)&1)==1)==bit;
    float r=on ? .44+.13*tint(q,T)+extra : 0.;
    r=mix(r, m>.5 ? .78 : rest*(.17+.1*tint(q,T)+extra*.8), L)*g;
    float d=length(fract(f)-.5), aa=1.3/(cell*.5*D);
    return smoothstep(r+aa*.5,r-aa*.5,d)*step(.02,r);
  }
  void main(){
    vec2 p=(gl_FragCoord.xy-.5*R)/D; p.y=-p.y; vec2 raw=p;
    float far=length(R/D)*.5;
    // Pointer lens and shock ring bend both sheets together, so they stay aligned.
    vec2 d=p-ptr; float l=exp(-dot(d,d)/19000.)*pa; p-=d*l*.3;
    float ring=exp(-pow((length(p-rc)-rip*far*1.25)/64.,2.))*(1.-rip)*step(.001,rip);
    p-=normalize(p-rc+.001)*ring*30.;
    p+=burst*(vec2(n(p*.012+T*.7),n(p*.012+40.-T*.7))-.5)*190.;
    vec2 A=p-a,B=p-b;
    float reach=length(box)*.5;
    float L=smoothstep(-80.,80.,lock*(reach+200.)-100.-length(A)+(n(A*.02)-.5)*260.*lock*(1.-lock));
    float g=smoothstep(0.,1.,grow*2.4-length(raw)/far*1.3);
    float extra=l*.16+ring*.22;

    vec3 c=ground;
    float ia=smoothstep(.7,-.7,sd(A,ha)), ib=smoothstep(.7,-.7,sd(B,hb))*showB;
    float sh=smoothstep(34.,-6.,sd(A-vec2(0,14),ha))*.22; c*=1.-sh*(1.-ia)*fade;
    c=mix(c,paper,ia);
    float da=dots(A,false,L,extra,g)*ia;
    c=mix(c,inkA,da);
    float sb=smoothstep(30.,-8.,sd(B-vec2(0,12),hb))*.2*showB*fade; c*=1.-sb*(1.-ib)*(1.-L*ia);
    vec3 fl=mix(film,mix(c,c*film+film*.04,.8),ia);
    c=mix(c,fl,ib*(1.-L*ia));
    float db=dots(B,true,L*ia,extra,g)*ib;
    c=mix(c,mix(inkB,over,da),db);
    float hi=smoothstep(.35,.65,msg(A));
    float quiet=step(msg((floor(A/cell)+.5)*cell),.5)*rest; // background dots only, so letter edges stay clean
    c=mix(c,mix(mix(paper,inkA,da*quiet),inkA,hi),smoothstep(.62,1.,L)*ia);
    o=vec4(c,1);
  }`;

  const NUMS = ['ax', 'ay', 'bx', 'by', 'lock', 'grow', 'wrong', 'burst', 'showB', 'px', 'py', 'pa', 'rip', 'fade', 'rx', 'ry'];
  const live = new Set();
  let paused = false;
  const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const probe = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const rgb = (v) => { probe.fillStyle = '#000'; probe.fillStyle = v; probe.fillRect(0, 0, 1, 1); return [...probe.getImageData(0, 0, 1, 1).data].slice(0, 3).map((x) => x / 255); };

  class Sheet {
    /* opts: cell, colours {ground,paper,film,inkA,inkB,over} as CSS variable names,
       layout(w,h) -> {box:[w,h], ha:[..], hb:[..]}, draw(ctx,w,h) paints the message in white */
    constructor(canvas, opts) {
      this.c = canvas; this.o = opts; this.ok = false;
      this.s = { ax: 0, ay: 0, bx: 0, by: 0, lock: 0, grow: 1, wrong: 0, burst: 0, showB: 1, px: 0, py: 0, pa: 0, rip: 0, fade: 1, rx: 0, ry: 0 };
      this.t = Math.random() * 20; this.last = ''; this.seen = false;
      const gl = this.gl = canvas.getContext('webgl2', { antialias: false, alpha: false, powerPreference: 'high-performance' });
      if (!gl) { canvas.closest('[data-sheet]')?.classList.add('no-gl'); return; }
      const sh = (type, src) => { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(s)); return s; };
      const p = gl.createProgram();
      gl.attachShader(p, sh(gl.VERTEX_SHADER, VERT)); gl.attachShader(p, sh(gl.FRAGMENT_SHADER, FRAG));
      gl.linkProgram(p); gl.useProgram(p);
      this.u = {};
      for (let i = gl.getProgramParameter(p, gl.ACTIVE_UNIFORMS); i--;) { const n = gl.getActiveUniform(p, i).name; this.u[n] = gl.getUniformLocation(p, n); }
      gl.bindVertexArray(gl.createVertexArray());
      gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
      for (const k of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, k, gl.CLAMP_TO_EDGE);
      for (const k of [gl.TEXTURE_MIN_FILTER, gl.TEXTURE_MAG_FILTER]) gl.texParameteri(gl.TEXTURE_2D, k, gl.LINEAR);
      this.ok = true;
      this.mask = document.createElement('canvas');
      new ResizeObserver(() => this.resize()).observe(canvas);
      new IntersectionObserver((e) => { this.seen = e[e.length - 1].isIntersecting; }, { rootMargin: '80px' }).observe(canvas);
      if (opts.lens !== false && matchMedia('(hover:hover)').matches) {
        const host = opts.lens || canvas;
        host.addEventListener('pointermove', (e) => { const r = canvas.getBoundingClientRect(); this.aim = [e.clientX - r.left - r.width / 2, e.clientY - r.top - r.height / 2, 1]; });
        host.addEventListener('pointerleave', () => { if (this.aim) this.aim[2] = 0; });
      }
      this.recolour(); this.resize(true); live.add(this);
      canvas.addEventListener('webglcontextlost', () => { live.delete(this); canvas.closest('[data-sheet]')?.classList.add('no-gl'); });
    }
    recolour() { if (!this.ok) return; for (const [k, v] of Object.entries(this.o.colours)) this.gl.uniform3fv(this.u[k], rgb(css(v))); this.last = ''; }
    resize(first) {
      const { clientWidth: w, clientHeight: h } = this.c; if (!w || !h || !this.ok) return;
      this.w = w; this.h = h; this.d = Math.min(devicePixelRatio || 1, 1.75);
      this.c.width = Math.round(w * this.d); this.c.height = Math.round(h * this.d);
      this.gl.viewport(0, 0, this.c.width, this.c.height);
      this.g = this.o.layout(w, h); this.cell = this.g.cell || 10;
      this.fresh = true; this.repaint(); if (!first) this.o.onresize?.(this.g, w, h); // callbacks wait until the caller holds the instance
    }
    repaint() {
      if (!this.ok || !this.g) return;
      const [w, h] = this.g.box, m = this.mask, x = m.getContext('2d'), k = Math.min(2, 2048 / Math.max(w, h));
      m.width = Math.round(w * k); m.height = Math.round(h * k);
      x.fillStyle = '#000'; x.fillRect(0, 0, m.width, m.height); x.scale(k, k); x.fillStyle = x.strokeStyle = '#fff';
      this.o.draw(x, w, h);
      this.gl.texImage2D(this.gl.TEXTURE_2D, 0, this.gl.RGBA, this.gl.RGBA, this.gl.UNSIGNED_BYTE, m); this.last = '';
    }
    frame(dt) {
      if (!this.g || (!this.seen && !this.fresh)) return;
      this.fresh = false; // one frame is drawn even off screen, so nothing scrolls in blank
      const s = this.s, gl = this.gl, u = this.u;
      if (this.aim) { s.px += (this.aim[0] - s.px) * .14; s.py += (this.aim[1] - s.py) * .14; s.pa += ((paused ? 0 : this.aim[2]) - s.pa) * .08; if (s.pa < .002) s.pa = 0; }
      if (!paused) this.t += dt;
      const key = NUMS.map((k) => s[k]).join() + this.t + this.o.rest; if (key === this.last) return; this.last = key;
      gl.uniform2f(u.R, this.c.width, this.c.height); gl.uniform2f(u.a, s.ax, s.ay); gl.uniform2f(u.b, s.bx, s.by);
      gl.uniform2fv(u.ha, this.g.ha); gl.uniform2fv(u.hb, this.g.hb); gl.uniform2fv(u.box, this.g.box); gl.uniform2f(u.ptr, s.px, s.py);
      gl.uniform2f(u.rc, s.rx, s.ry); gl.uniform1f(u.D, this.d); gl.uniform1f(u.T, this.t); gl.uniform1f(u.cell, this.cell);
      for (const k of ['lock', 'grow', 'wrong', 'burst', 'showB', 'pa', 'rip', 'fade']) gl.uniform1f(u[k], s[k]);
      gl.uniform1f(u.rest, this.o.rest || 0);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
    drop() { live.delete(this); this.gl?.getExtension('WEBGL_lose_context')?.loseContext(); }
    static tick(dt) { for (const s of live) s.frame(Math.min(dt, .05)); }
    static pause(v) { paused = v; }
    static recolour() { for (const s of live) { s.fresh = true; s.recolour(); } }
    /* Fit lines of heavy type into w x h. */
    static type(x, lines, w, h, lead = .86) {
      let size = h / (lines.length * lead);
      x.font = `700 ${size}px "Familjen Grotesk"`;
      size *= Math.min(1, w / Math.max(...lines.map((l) => x.measureText(l).width)));
      x.font = `700 ${size}px "Familjen Grotesk"`; x.textAlign = 'center'; x.textBaseline = 'alphabetic';
      const total = size * lead * (lines.length - 1) + size * .7;
      lines.forEach((l, i) => x.fillText(l, x.canvas.width / x.getTransform().a / 2, (x.canvas.height / x.getTransform().a - total) / 2 + size * .7 + i * size * lead));
    }
  }
  window.Sheet = Sheet;
})();
