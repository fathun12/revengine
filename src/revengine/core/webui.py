"""Read a web page's UI and motion (CSS animations, transitions, scroll reveals) with a headless Edge/Chrome.
The page's own JavaScript runs; nothing is clicked or typed. Only scrolling. Uses the network (URL given only)."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import urllib.robotparser
import zlib
from html import unescape as _unescape
from pathlib import Path

from revengine.core import website
from revengine.core.config import WORKSPACE
from revengine.core.detect import Kind
from revengine.core.report import Report, Section

WARNING = (
    "Halaman akan DIBUKA di browser tanpa tampilan (Edge/Chrome). JavaScript milik situs ikut berjalan "
    "dan halaman digulir otomatis; kursor digerakkan ke beberapa elemen (hover). Tidak ada klik atau pengisian form. "
    "Mode banyak halaman: satu domain, maksimal 1000 halaman, robots.txt dihormati. Pakai hanya untuk situs yang boleh kamu analisis."
)
CALL_TIMEOUT = 120
LOAD_TIMEOUT = 30
MAX_STEPS = 40
MAX_PAGES = 1000
SKIP_EXT = (".pdf", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".zip", ".mp4", ".mp3", ".css", ".js", ".ico", ".xml", ".json", ".woff", ".woff2")
HINTS = {
    "[data-projection-id]": "Framer Motion",
    "[data-framer-appear-id]": "situs Framer",
    "[data-aos]": "AOS",
    "[data-w-id]": "Webflow Interactions",
    ".lenis": "Lenis (smooth scroll)",
    "[data-splitting]": "Splitting.js",
    "lottie-player": "Lottie",
    "dotlottie-player": "Lottie",
    "dotlottie-wc": "Lottie",
    ".swiper": "Swiper",
    ".wow": "WOW.js",
    "[data-scroll-container]": "Locomotive Scroll",
}
LIB_RE = re.compile(
    r"(?<![A-Za-z])(gsap|scrolltrigger|lenis|locomotive|aos|anime|three|lottie|swiper|framer|splitting|barba|scrollreveal|rellax|pixi|spline|rive)(?![A-Za-z])",
    re.I,
)

HOOK = r"""
(() => { try {
  const L = window.__rv = { waapi: [], io: 0, ioOpts: [], scroll: 0, wheel: 0, mousemove: 0, pointermove: 0, raf: 0 };
  const nm = (e) => { try { return (e.tagName || '') + (e.id ? '#' + e.id : '') + (typeof e.className === 'string' && e.className.trim() ? '.' + e.className.trim().split(/\s+/).slice(0, 2).join('.') : ''); } catch (x) { return '?'; } };
  const A = Element.prototype.animate;
  if (A) Element.prototype.animate = function (k, o) {
    try { if (L.waapi.length < 60) L.waapi.push({ el: nm(this), kf: JSON.stringify(k).slice(0, 300), opt: JSON.stringify(o).slice(0, 200) }); } catch (x) {}
    return A.apply(this, arguments);
  };
  const IO = window.IntersectionObserver;
  if (IO) {
    const W = function (cb, opt) { L.io++; try { if (L.ioOpts.length < 10) L.ioOpts.push(JSON.stringify(opt || {}).slice(0, 120)); } catch (x) {} return new IO(cb, opt); };
    W.prototype = IO.prototype;
    window.IntersectionObserver = W;
  }
  const AE = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (t) {
    if (t === 'scroll' || t === 'wheel' || t === 'mousemove' || t === 'pointermove') L[t]++;
    return AE.apply(this, arguments);
  };
  const R = window.requestAnimationFrame;
  window.requestAnimationFrame = function (f) { L.raf++; return R.call(window, f); };
} catch (x) {} })();
"""

DEFS = r"""
(() => {
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const sel = (e) => {
    if (!e || !e.tagName) return '?';
    let s = e.tagName.toLowerCase();
    if (e.id) s += '#' + e.id;
    const c = typeof e.className === 'string' ? e.className.trim().split(/\s+/).filter(Boolean).slice(0, 3) : [];
    if (c.length) s += '.' + c.join('.');
    return s.slice(0, 80);
  };
  const bump = (m, k) => m.set(k, (m.get(k) || 0) + 1);
  const top = (m, n) => [...m].sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, v]) => k + ' x' + v);
  const snap = (e) => { const c = getComputedStyle(e); return { o: c.opacity, t: c.transform, v: c.visibility, f: c.filter, p: c.clipPath }; };
  const key = (s) => s.o + '|' + s.t + '|' + s.v + '|' + s.f + '|' + s.p;
  const clsOf = (e) => (typeof e.className === 'string' ? e.className : '');
  let tracked = [];
  let stepNo = 0;

  window.__rvPrep = async () => {
    tracked = []; stepNo = 0;
    window.scrollTo(0, 0); await sleep(300);
    const out = {};
    out.title = document.title.slice(0, 120);
    out.vw = innerWidth; out.vh = innerHeight;
    out.scrollHeight = Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0);
    const g = ['gsap', 'ScrollTrigger', 'Lenis', 'lenis', 'AOS', 'anime', 'THREE', 'lottie', 'bodymovin', 'LocomotiveScroll', 'ScrollReveal', 'Swiper', 'WOW', 'Splitting', 'SplitType', 'Rellax', 'barba', 'Vivus', 'particlesJS', 'PIXI', 'Matter', 'ScrollMagic', 'TweenMax', 'TweenLite', 'Webflow', 'jQuery', 'React', 'Vue', '__NEXT_DATA__', '__NUXT__'];
    out.globals = g.filter((k) => { try { return typeof window[k] !== 'undefined'; } catch (x) { return false; } });
    const markerSel = ['[data-aos]', '[data-scroll]', '[data-scroll-container]', '[data-sal]', '[data-wow-delay]', '.wow', '.swiper', '[data-framer-name]', '[data-framer-appear-id]', '[data-projection-id]', '.lenis', '[data-splitting]', 'dotlottie-wc', '[data-w-id]', 'canvas', 'video', 'svg', 'lottie-player', 'dotlottie-player', '[class*="reveal"]', '[class*="fade"]', '[class*="parallax"]', '[class*="marquee"]'];
    out.markers = {};
    for (const s of markerSel) { try { out.markers[s] = document.querySelectorAll(s).length; } catch (x) {} }
    const r0 = window.__rv ? window.__rv.raf : 0;
    await sleep(1000);
    out.rafPerSec = (window.__rv ? window.__rv.raf : 0) - r0;
    out.hook = window.__rv ? JSON.parse(JSON.stringify(window.__rv)) : {};
    out.scripts = [...document.scripts].map((s) => s.src).filter(Boolean).slice(0, 80);
    out.styles = [...document.querySelectorAll('link[rel~="stylesheet"]')].map((l) => l.href).slice(0, 40);
    {
      const fixUrl = (h) => h.trim().replace(/^(https?:)[/](?![/])/i, '$1//');
      const absUrl = (a) => { try { return new URL(fixUrl(a.getAttribute('href')), document.baseURI).href; } catch (x) { return ''; } };
      const found = [...document.querySelectorAll('a[href], area[href]')].map(absUrl);
      for (const f of document.querySelectorAll('iframe')) {
        try {
          let html = f.getAttribute('srcdoc') || '';
          const src = f.getAttribute('src') || '';
          const c = src.indexOf(',');
          const head = src.slice(0, c).toLowerCase();
          if (!html && c > 0 && head.startsWith('data:text/html')) html = head.endsWith(';base64') ? atob(src.slice(c + 1)) : decodeURIComponent(src.slice(c + 1));
          if (html) found.push(...[...new DOMParser().parseFromString(html, 'text/html').querySelectorAll('a[href], area[href]')].map(absUrl));
        } catch (x) {}
      }
      out.links = [...new Set(found.filter(Boolean))];
    }

    const kf = [], media = new Set(), vars = {}, fontFaces = [];
    const rules = { transition: 0, animation: 0, timeline: 0, sticky: 0, snap: 0, smooth: 0, willChange: 0, backdrop: 0, clip: 0 };
    let blocked = 0;
    const has = (s, names) => names.some((n) => s.getPropertyValue(n));
    const walk = (list) => {
      for (const r of list) {
        if (r instanceof CSSKeyframesRule) {
          if (kf.length < 80) kf.push({ name: r.name, frames: [...r.cssRules].map((f) => f.keyText + '{' + f.style.cssText + '}').join(' ').slice(0, 500) });
        } else if (r instanceof CSSMediaRule) {
          media.add(r.conditionText || r.media.mediaText); walk(r.cssRules);
        } else if (r instanceof CSSFontFaceRule) {
          const f = r.style.getPropertyValue('font-family').replace(/["']/g, '');
          if (f && !fontFaces.includes(f) && fontFaces.length < 20) fontFaces.push(f);
        } else if (r instanceof CSSStyleRule) {
          const s = r.style;
          if (has(s, ['transition', 'transition-property', 'transition-duration'])) rules.transition++;
          if (has(s, ['animation', 'animation-name'])) rules.animation++;
          if (has(s, ['animation-timeline', 'scroll-timeline', 'view-timeline', 'scroll-timeline-name', 'view-timeline-name'])) rules.timeline++;
          if (s.getPropertyValue('position') === 'sticky') rules.sticky++;
          if (s.getPropertyValue('scroll-snap-type')) rules.snap++;
          if (s.getPropertyValue('scroll-behavior') === 'smooth') rules.smooth++;
          if (s.getPropertyValue('will-change')) rules.willChange++;
          if (has(s, ['backdrop-filter', '-webkit-backdrop-filter'])) rules.backdrop++;
          if (s.getPropertyValue('clip-path')) rules.clip++;
          if (/^(:root|html|body)$/.test(r.selectorText || '')) {
            for (let i = 0; i < s.length; i++) {
              const p = s[i];
              if (p.startsWith('--') && Object.keys(vars).length < 60) vars[p] = s.getPropertyValue(p).trim().slice(0, 60);
            }
          }
          if (r.cssRules && r.cssRules.length) walk(r.cssRules);
        } else if (r.cssRules) {
          walk(r.cssRules);
        }
      }
    };
    for (const sh of [...document.styleSheets, ...(document.adoptedStyleSheets || [])]) { try { walk(sh.cssRules); } catch (x) { blocked++; } }
    out.keyframes = kf; out.rules = rules; out.media = [...media].slice(0, 40); out.vars = vars; out.fontFaces = fontFaces; out.blockedSheets = blocked;

    const els = [...document.querySelectorAll('body *')].slice(0, 4000);
    const trans = new Map(), anim = new Map(), fonts = new Map(), colors = new Map();
    const layout = { flex: 0, grid: 0, fixed: 0, sticky: 0 };
    let willChange = 0, timelineEls = 0;
    const hint = /reveal|fade|aos|animate|appear|in-view|inview|scroll-|slide|zoom/i;
    for (const e of els) {
      const cs = getComputedStyle(e);
      if (cs.transitionDuration && cs.transitionDuration.split(',').some((x) => parseFloat(x) > 0)) bump(trans, cs.transitionProperty + ' | ' + cs.transitionDuration + ' | ' + cs.transitionTimingFunction);
      if (cs.animationName && cs.animationName !== 'none') bump(anim, cs.animationName + ' | ' + cs.animationDuration + ' | ' + cs.animationTimingFunction + ' | ulang ' + cs.animationIterationCount + ' | tunda ' + cs.animationDelay);
      if (cs.willChange && cs.willChange !== 'auto') willChange++;
      if (cs.animationTimeline && cs.animationTimeline !== 'auto') timelineEls++;
      bump(fonts, cs.fontFamily.split(',')[0].trim().replace(/["']/g, ''));
      if (cs.color) bump(colors, cs.color);
      if (cs.backgroundColor && cs.backgroundColor !== 'rgba(0, 0, 0, 0)') bump(colors, cs.backgroundColor);
      if (cs.display.indexOf('flex') >= 0) layout.flex++;
      if (cs.display.indexOf('grid') >= 0) layout.grid++;
      if (cs.position === 'fixed') layout.fixed++;
      if (cs.position === 'sticky') layout.sticky++;
      const tprop = /(^|,\s*)(all|opacity|transform|visibility|filter|clip-path)\s*(,|$)/.test(cs.transitionProperty);
      const moving = (tprop && cs.transitionDuration.split(',').some((x) => parseFloat(x) > 0)) || (cs.animationName !== 'none' && cs.animationIterationCount.indexOf('infinite') < 0) || (cs.animationTimeline && cs.animationTimeline !== 'auto');
      const maybe = parseFloat(cs.opacity) < 0.99 || cs.visibility === 'hidden' || cs.transform !== 'none' || cs.filter !== 'none' || cs.clipPath !== 'none' || hint.test(clsOf(e)) || moving;
      if (maybe && tracked.length < 1500) {
        const r = e.getBoundingClientRect();
        if (r.width >= 8 && r.height >= 8) { const s0 = snap(e); tracked.push({ e, s0, last: key(s0), cur: s0, cls0: clsOf(e), changes: 0, first: -1, box: [Math.round(r.left), Math.round(r.top + window.scrollY), Math.round(r.width), Math.round(r.height)] }); }
      }
    }
    out.transitions = top(trans, 40); out.animations = top(anim, 40); out.fonts = top(fonts, 8); out.colors = top(colors, 12);
    out.layout = layout; out.willChange = willChange; out.timelineEls = timelineEls; out.tracked = tracked.length;
    out.running = document.getAnimations().slice(0, 80).map((a) => {
      const ef = a.effect; let tm = {}, kfs = [];
      try { tm = ef.getTiming(); } catch (x) {}
      try { kfs = ef.getKeyframes().slice(0, 6).map((k) => { const o = {}; for (const p in k) { if (p !== 'computedOffset' && p !== 'composite') o[p] = String(k[p]).slice(0, 50); } return o; }); } catch (x) {}
      return { kind: a.constructor.name, name: a.animationName || a.transitionProperty || a.id || '', target: sel(ef && ef.target), duration: String(tm.duration), delay: tm.delay, easing: tm.easing, iterations: String(tm.iterations), direction: tm.direction, state: a.playState, keyframes: kfs };
    });
    return JSON.stringify(out);
  };

  window.__rvStep = async (y) => {
    window.scrollTo(0, y); await sleep(350); stepNo++;
    for (const t of tracked) {
      if (!t.e.isConnected) { t.gone = true; continue; }
      const s = snap(t.e), k = key(s);
      if (k !== t.last) { t.changes++; if (t.first < 0) t.first = stepNo - 1; t.last = k; t.cur = s; }
    }
    return JSON.stringify({ y: Math.round(window.scrollY), anims: document.getAnimations().length, raf: window.__rv ? window.__rv.raf : 0 });
  };

  window.__rvFinal = async () => {
    window.scrollTo(0, 0); await sleep(900);
    const res = [];
    let detached = 0;
    for (const t of tracked) {
      if (t.gone) { detached++; continue; }
      if (t.changes === 0) continue;
      const c1 = clsOf(t.e).split(/\s+/).filter(Boolean), c0 = t.cls0.split(/\s+/).filter(Boolean);
      const added = c1.filter((x) => !c0.includes(x)).slice(0, 4), removed = c0.filter((x) => !c1.includes(x)).slice(0, 4);
      const kind = added.length || removed.length ? 'kelas berubah' : t.changes >= 4 ? 'terkait scroll (parallax/scrub)' : 'transisi/animasi';
      res.push({ el: sel(t.e), box: t.box, kind, first: t.first, changes: t.changes, from: t.s0, to: t.cur, added, removed, reverts: key(snap(t.e)) === key(t.s0) });
    }
    res.sort((a, b) => a.first - b.first);
    return JSON.stringify({ tracked: tracked.length, detached, reveals: res.slice(0, 300) });
  };
  let hov = [];
  const HK = ['opacity', 'transform', 'scale', 'translate', 'color', 'background', 'shadow', 'filter', 'border', 'outline', 'textDecoration', 'width', 'height', 'bgSize', 'bgPos', 'clipPath'];
  const HS = (e) => {
    const c = getComputedStyle(e);
    return { opacity: c.opacity, transform: c.transform, scale: c.scale, translate: c.translate, color: c.color, background: c.backgroundColor, shadow: c.boxShadow, filter: c.filter, border: c.borderTopWidth === '0px' ? 'none' : c.borderTopColor, outline: c.outlineStyle === 'none' ? 'none' : c.outlineStyle + ' ' + c.outlineColor, textDecoration: c.textDecorationLine, width: c.width, height: c.height, bgSize: c.backgroundSize, bgPos: c.backgroundPosition, clipPath: c.clipPath };
  };
  const scopeOf = (e) => {
    const r = e.getBoundingClientRect(), a = Math.max(r.width * r.height, 1);
    let s = e;
    for (let p = e.parentElement, d = 0; p && p !== document.body && d < 8; p = p.parentElement, d++) {
      const q = p.getBoundingClientRect();
      if (q.width * q.height > a * 2) break;
      s = p;
    }
    return s;
  };
  window.__rvHoverTargets = async () => {
    window.scrollTo(0, 0); await sleep(300);
    hov = [];
    const seen = new Set();
    const pool = [];
    const docH = Math.max(document.documentElement.scrollHeight, innerHeight);
    const cand = document.querySelectorAll('a[href], button, [role="button"], [role="tab"], summary, input[type="submit"], [class*="card"], [class*="btn"], [class*="button"], [class*="item"], img');
    for (const e of cand) {
      if (pool.length >= 400) break;
      const r = e.getBoundingClientRect();
      if (r.width < 20 || r.height < 12 || r.left < 0 || r.right > innerWidth) continue;
      const cs = getComputedStyle(e);
      if (cs.visibility === 'hidden' || cs.display === 'none') continue;
      const s = sel(e);
      if (seen.has(s)) continue;
      const x = Math.round(r.left + r.width / 2), y = Math.round(r.top + r.height / 2);
      if (r.top >= 0 && r.bottom <= innerHeight) {
        const hit = document.elementFromPoint(x, y);
        if (!hit || !(e === hit || e.contains(hit))) continue;
      }
      seen.add(s);
      const ms = (v) => v.split(',').map((q) => (parseFloat(q) || 0) * (q.trim().endsWith('ms') ? 1 : 1000));
      const dur = Math.max(...ms(cs.transitionDuration), ...['::before', '::after'].map((q) => Math.max(...ms(getComputedStyle(e, q).transitionDuration)))), dly = Math.max(...ms(cs.transitionDelay));
      let kidMs = 0, hidden = false;
      const sc = scopeOf(e);
      for (const k of [sc, ...sc.querySelectorAll('*')].slice(0, 60)) {
        const kc = getComputedStyle(k);
        kidMs = Math.max(kidMs, Math.max(...ms(kc.transitionDuration)) + Math.max(...ms(kc.transitionDelay)));
        if (k !== e && !hidden && parseFloat(kc.opacity) < 0.1 && k.getBoundingClientRect().width >= 20) hidden = true;
      }
      const interest = (cs.cursor === 'pointer' ? 2 : 0) + (dur > 0 ? 2 : 0) + (kidMs > 0 ? 1 : 0) + (/^(A|BUTTON|SUMMARY)$/.test(e.tagName) ? 1 : 0) + (hidden ? 3 : 0);
      if (interest > 0) pool.push({ e, sc, s, x, y: y + Math.round(window.scrollY), b: null, interest, ms: dur + dly + kidMs, band: Math.min(7, Math.floor((y + window.scrollY) / (docH / 8))) });
    }
    pool.sort((a, b) => b.interest - a.interest);
    const perBand = [0, 0, 0, 0, 0, 0, 0, 0];
    for (const p of pool) {
      if (hov.length >= 28) break;
      if (perBand[p.band] >= 4) continue;
      perBand[p.band]++;
      hov.push(p);
    }
    return JSON.stringify(hov.map((h, i) => ({ i, s: h.s, x: h.x, y: h.y, wait: Math.min(Math.round(h.ms) + 200, 1700) })));
  };
  const PK = ['opacity', 'transform', 'width', 'height', 'background', 'color', 'shadow', 'left', 'top'];
  const PS = (e, p) => {
    const c = getComputedStyle(e, p);
    if (!c.content || c.content === 'none' || c.content === 'normal') return null;
    return { opacity: c.opacity, transform: c.transform, width: c.width, height: c.height, background: c.backgroundColor, color: c.color, shadow: c.boxShadow, left: c.left, top: c.top };
  };
  const kidsOf = (root, self) => {
    const out = [], seenK = new Set();
    for (const k of [...(root !== self ? [root] : []), ...root.querySelectorAll('*')]) {
      if (out.length >= 60) break;
      if (k === self) continue;
      if (/^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|BR|SOURCE|TRACK)$/.test(k.tagName.toUpperCase())) continue;
      if (getComputedStyle(k).display === 'none') continue;
      const s = sel(k);
      if (seenK.has(s)) continue;
      seenK.add(s);
      out.push({ e: k, s, b: HS(k), pb: { '::before': PS(k, '::before'), '::after': PS(k, '::after') } });
    }
    return out;
  };
  window.__rvHoverAim = async (i) => {
    const h = hov[i], r0 = h.e.getBoundingClientRect();
    window.scrollTo({ top: Math.max(0, Math.round(r0.top + window.scrollY - innerHeight / 2 + r0.height / 2)), behavior: 'instant' });
    await sleep(900);
    const r = h.e.getBoundingClientRect();
    const x = Math.round(r.left + r.width / 2), y = Math.round(r.top + r.height / 2);
    const hit = document.elementFromPoint(x, y);
    if (!hit || !(h.e === hit || h.e.contains(hit))) return JSON.stringify(null);
    return JSON.stringify({ x, y });
  };
  window.__rvHoverBefore = (i) => { hov[i].b = HS(hov[i].e); hov[i].pb = { '::before': PS(hov[i].e, '::before'), '::after': PS(hov[i].e, '::after') }; hov[i].kids = kidsOf(hov[i].sc || hov[i].e, hov[i].e); return 'ok'; };
  window.__rvHoverAfter = (i) => {
    const h = hov[i], a = HS(h.e), c = getComputedStyle(h.e), changed = {};
    for (const k of HK) { if (a[k] !== h.b[k]) changed[k] = [String(h.b[k]).slice(0, 80), String(a[k]).slice(0, 80)]; }
    const pseudo = {};
    for (const p of ['::before', '::after']) {
      const pb = h.pb && h.pb[p], pa = PS(h.e, p);
      if (!pb && !pa) continue;
      const d = {};
      if (!pb || !pa) d.ada = [pb ? 'ada' : 'tidak ada', pa ? 'ada' : 'tidak ada'];
      else for (const k of PK) { if (pb[k] !== pa[k]) d[k] = [String(pb[k]).slice(0, 80), String(pa[k]).slice(0, 80)]; }
      if (Object.keys(d).length) pseudo[p] = d;
    }
    const rect = (x) => { const r = x.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top + window.scrollY), Math.round(r.width), Math.round(r.height)]; };
    const kids = [];
    for (const kd of h.kids || []) {
      const ka = HS(kd.e), kc = {}, kp = {};
      for (const key of HK) { if (ka[key] !== kd.b[key]) kc[key] = [String(kd.b[key]).slice(0, 80), String(ka[key]).slice(0, 80)]; }
      for (const p of ['::before', '::after']) {
        const pb = kd.pb[p], pa = PS(kd.e, p);
        if (!pb && !pa) continue;
        const d = {};
        if (!pb || !pa) d.ada = [pb ? 'ada' : 'tidak ada', pa ? 'ada' : 'tidak ada'];
        else for (const key of PK) { if (pb[key] !== pa[key]) d[key] = [String(pb[key]).slice(0, 80), String(pa[key]).slice(0, 80)]; }
        if (Object.keys(d).length) kp[p] = d;
      }
      if (Object.keys(kc).length || Object.keys(kp).length) kids.push({ sel: kd.s, box: rect(kd.e), changed: kc, pseudo: kp });
    }
    return JSON.stringify({ sel: h.s, box: rect(h.e), changed, pseudo, kids, transition: c.transitionProperty + ' ' + c.transitionDuration + ' ' + c.transitionTimingFunction });
  };
  window.__rvUiTree = () => {
    const NL = String.fromCharCode(10);
    const SKIPT = /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|LINK|META|HEAD|BR|SOURCE|TRACK)$/;
    const LEAF = /^(SVG|CANVAS|VIDEO|IMG|IFRAME|INPUT|TEXTAREA|SELECT)$/;
    const px = (v) => Math.round(parseFloat(v) || 0);
    const short = (v, n) => String(v).slice(0, n);
    const quad = (c, p) => { const a = ['Top', 'Right', 'Bottom', 'Left'].map((s) => px(c[p + s])); return a.every((v) => v === 0) ? '' : a.join(' '); };
    const lines = [];
    let count = 0;
    const svgSeen = new Map();
    const props = (e, c, pc) => {
      const o = [], d = c.display;
      if (d !== 'block' && d !== 'inline') o.push('display ' + d);
      if (c.position !== 'static') o.push('position ' + c.position + (c.position !== 'relative' ? ' top ' + c.top + ' left ' + c.left + ' right ' + c.right + ' bottom ' + c.bottom : '') + (c.zIndex !== 'auto' ? ' z' + c.zIndex : ''));
      if (d.indexOf('flex') >= 0) o.push('flex ' + c.flexDirection + (c.flexWrap !== 'nowrap' ? ' ' + c.flexWrap : '') + ' justify ' + c.justifyContent + ' align ' + c.alignItems);
      if (d.indexOf('grid') >= 0) { const tr = (c.gridTemplateColumns === 'none' ? '' : c.gridTemplateColumns).split(' ').filter((t) => /^[0-9.]/.test(t)); o.push('grid ' + tr.length + ' kolom, trek pertama ' + (tr[0] || '-')); }
      if ((d.indexOf('flex') >= 0 || d.indexOf('grid') >= 0) && (c.rowGap !== 'normal' || c.columnGap !== 'normal')) o.push('gap ' + c.rowGap + ' ' + c.columnGap);
      const pd = quad(c, 'padding'); if (pd) o.push('padding ' + pd);
      const mg = quad(c, 'margin'); if (mg) o.push('margin ' + mg);
      if (c.maxWidth !== 'none') o.push('max-width ' + c.maxWidth);
      if (c.overflowX !== 'visible' || c.overflowY !== 'visible') o.push('overflow ' + c.overflowX + '/' + c.overflowY);
      if (c.backgroundColor !== 'rgba(0, 0, 0, 0)') o.push('latar ' + c.backgroundColor);
      if (c.backgroundImage !== 'none') o.push('latar-gambar ' + short(c.backgroundImage.replace(/url\("data:(?:[^"\\]|\\.)*"\)/g, 'url(data:)').replace(/url\("((?:[^"\\]|\\.)*)"\)/g, 'url($1)'), 400) + ' size ' + c.backgroundSize + ' pos ' + c.backgroundPosition);
      if (c.borderTopWidth !== '0px' || c.borderBottomWidth !== '0px' || c.borderLeftWidth !== '0px') o.push('border ' + c.borderTopWidth + ' ' + c.borderTopStyle + ' ' + c.borderTopColor + (c.borderBottomWidth !== c.borderTopWidth ? ' (bawah ' + c.borderBottomWidth + ')' : ''));
      if (c.borderTopLeftRadius !== '0px') o.push('radius ' + c.borderTopLeftRadius);
      if (c.boxShadow !== 'none') o.push('bayangan ' + short(c.boxShadow, 80));
      if (c.opacity !== '1') o.push('opacity ' + c.opacity);
      if (c.transform !== 'none') o.push('transform ' + short(c.transform, 70));
      if (c.translate !== 'none') o.push('translate ' + c.translate);
      if (c.scale !== 'none') o.push('scale ' + c.scale);
      if (c.filter !== 'none') o.push('filter ' + short(c.filter, 60));
      if (c.backdropFilter && c.backdropFilter !== 'none') o.push('backdrop ' + short(c.backdropFilter, 60));
      if (c.clipPath !== 'none') o.push('clip-path ' + short(c.clipPath, 60));
      if (c.mixBlendMode !== 'normal') o.push('blend ' + c.mixBlendMode);
      if (c.objectFit && c.objectFit !== 'fill' && /^(IMG|VIDEO)$/.test(e.tagName.toUpperCase())) o.push('object-fit ' + c.objectFit);
      if (c.visibility !== pc.visibility) o.push('visibility ' + c.visibility);
      if (c.cursor === 'pointer') o.push('cursor pointer');
      if (c.willChange !== 'auto') o.push('will-change ' + c.willChange);
      const hasText = [...e.childNodes].some((n) => n.nodeType === 3 && n.nodeValue.trim());
      if (hasText) {
        const f = [];
        if (c.fontSize !== pc.fontSize) f.push(c.fontSize);
        if (c.fontWeight !== pc.fontWeight) f.push('w' + c.fontWeight);
        if (c.lineHeight !== pc.lineHeight) f.push('lh ' + c.lineHeight);
        if (c.letterSpacing !== pc.letterSpacing) f.push('ls ' + c.letterSpacing);
        if (c.fontFamily !== pc.fontFamily) f.push(c.fontFamily.split(',')[0].trim());
        if (c.color !== pc.color) f.push('warna ' + c.color);
        if (c.textAlign !== pc.textAlign) f.push('rata ' + c.textAlign);
        if (c.textTransform !== 'none' && c.textTransform !== pc.textTransform) f.push(c.textTransform);
        if (f.length) o.push('teks ' + f.join(' '));
      }
      if (c.transitionDuration.split(',').some((v) => parseFloat(v) > 0)) o.push('transisi ' + short(c.transitionProperty, 200) + ' ' + short(c.transitionDuration, 100) + ' ' + short(c.transitionTimingFunction, 200) + (c.transitionDelay.split(',').some((v) => parseFloat(v) > 0) ? ' tunda ' + c.transitionDelay : ''));
      if (c.animationName !== 'none') o.push('animasi ' + c.animationName + ' ' + c.animationDuration + ' ' + c.animationTimingFunction + ' x' + c.animationIterationCount + (c.animationDelay !== '0s' ? ' tunda ' + c.animationDelay : '') + (c.animationTimeline && c.animationTimeline !== 'auto' ? ' timeline ' + c.animationTimeline : ''));
      return o;
    };
    const leaf = (k, r, where) => {
      const t = k.tagName.toUpperCase();
      if (t === 'IMG') { const u = k.currentSrc || k.getAttribute('src') || ''; return ' src ' + short(u.indexOf('data:') === 0 ? 'data:' : u, 300) + (k.naturalWidth ? ' natural ' + k.naturalWidth + 'x' + k.naturalHeight : ''); }
      if (t === 'SVG') {
        const vb = k.getAttribute('viewBox') ? ' viewBox ' + k.getAttribute('viewBox') : '';
        const ps = [...k.querySelectorAll('path')].map((p) => p.getAttribute('d') || '').filter(Boolean);
        if (!ps.length) return vb;
        const d = ps.join(' | ');
        if (svgSeen.has(d)) return vb + ' | path sama dengan svg ' + svgSeen.get(d);
        svgSeen.set(d, where);
        const fill = getComputedStyle(k.querySelector('path')).fill;
        const cap = r.width >= 30 || r.height >= 30 ? 3000 : 600;
        return vb + ' | fill ' + fill + ' | path ' + short(d, cap) + (d.length > cap ? ' (terpotong)' : '');
      }
      if (t === 'VIDEO') return ' video' + (k.getAttribute('poster') ? ' poster ' + short(k.getAttribute('poster'), 100) : '');
      return '';
    };
    const walk = (e, depth, pc) => {
      if (count >= 1500 || depth > 40) return;
      const sigs = new Map(), skipped = new Map();
      for (const k of e.children) {
        if (SKIPT.test(k.tagName.toUpperCase())) continue;
        const c = getComputedStyle(k);
        if (c.display === 'none') continue;
        const r = k.getBoundingClientRect();
        if (r.width === 0 && r.height === 0 && c.position !== 'fixed') {
          if (c.overflowX === 'visible' && c.overflowY === 'visible') walk(k, depth, pc);
          continue;
        }
        const p = props(k, c, pc).join(' | ');
        const sg = sel(k) + '@@' + p;
        const n = (sigs.get(sg) || 0) + 1;
        sigs.set(sg, n);
        if (n > 3) { skipped.set(sg, (skipped.get(sg) || 0) + 1); continue; }
        count++;
        const own = [...k.childNodes].filter((x) => x.nodeType === 3).map((x) => x.nodeValue.trim()).filter(Boolean).join(' ').slice(0, 40);
        lines.push('  '.repeat(depth) + sel(k) + ' [' + Math.round(r.left) + ',' + Math.round(r.top + window.scrollY) + ' ' + Math.round(r.width) + 'x' + Math.round(r.height) + ']' + (p ? ' ' + p : '') + leaf(k, r, '[' + Math.round(r.left) + ',' + Math.round(r.top + window.scrollY) + ' ' + Math.round(r.width) + 'x' + Math.round(r.height) + ']') + (own ? ' "' + own + '"' : ''));
        if (!LEAF.test(k.tagName.toUpperCase())) walk(k, depth + 1, c);
      }
      for (const [sg, n] of skipped) lines.push('  '.repeat(depth) + '... +' + n + ' sejenis: ' + sg.split('@@')[0]);
    };
    const b = document.body, bc = getComputedStyle(b), br = b.getBoundingClientRect();
    lines.push('body [' + Math.round(br.width) + 'x' + Math.round(br.height) + '] font ' + bc.fontFamily.split(',')[0].trim() + ' ' + bc.fontSize + ' w' + bc.fontWeight + ' lh ' + bc.lineHeight + ' warna ' + bc.color + ' latar ' + bc.backgroundColor);
    walk(b, 1, bc);
    return JSON.stringify({ tree: lines.join(NL), n: count, truncated: count >= 1500 });
  };
  window.__rvMarkdown = () => {
    const NL = String.fromCharCode(10), BT = String.fromCharCode(96), NB = String.fromCharCode(160);
    const SKIPT = /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|SVG|CANVAS|IFRAME|LINK|META|HEAD|OBJECT|EMBED)$/;
    const BLOCK = /^(ADDRESS|ARTICLE|ASIDE|BLOCKQUOTE|DETAILS|DIALOG|DIV|DL|DT|DD|FIELDSET|FIGURE|FIGCAPTION|FOOTER|FORM|H1|H2|H3|H4|H5|H6|HEADER|HR|LI|MAIN|NAV|OL|P|PRE|SECTION|SUMMARY|TABLE|UL|VIDEO)$/;
    const col = (s) => { let o = '', p = false; for (const ch of s) { if (ch.charCodeAt(0) <= 32 || ch === NB) { if (!p) o += ' '; p = true; } else { o += ch; p = false; } } return o; };
    const ws = (s) => col(s).trim();
    const abs = (u) => { try { return u && u.indexOf('data:') !== 0 ? new URL(u, document.baseURI).href : ''; } catch (x) { return ''; } };
    const gone = (e) => { if (SKIPT.test(e.tagName.toUpperCase()) || e.hidden) return true; const c = getComputedStyle(e); return c.display === 'none' || c.visibility === 'hidden'; };
    const gap = (c) => (c.nodeType === 1 && getComputedStyle(c).display !== 'inline' ? ' ' : '');
    const inl = (n) => {
      if (n.nodeType === 3) return col(n.nodeValue);
      if (n.nodeType !== 1 || gone(n)) return '';
      const t = n.tagName.toUpperCase();
      if (t === 'BR') return ' ';
      if (t === 'IMG') {
        const src = abs(n.currentSrc || n.getAttribute('src') || n.getAttribute('data-src') || '');
        if (!src) return '';
        const r = n.getBoundingClientRect();
        return '![' + ws(n.getAttribute('alt') || '') + '](' + src + (r.width ? ' "' + Math.round(r.width) + 'x' + Math.round(r.height) + '"' : '') + ')';
      }
      if (t === 'INPUT' || t === 'TEXTAREA' || t === 'SELECT') {
        const ty = n.getAttribute('type') || '';
        const ph = ws(n.getAttribute('placeholder') || n.getAttribute('aria-label') || n.getAttribute('name') || '');
        return ty === 'hidden' ? '' : '[' + t.toLowerCase() + (ty ? ':' + ty : '') + (ph ? ' ' + ph : '') + ']';
      }
      let s = '';
      for (const c of n.childNodes) s += gap(c) + inl(c) + gap(c);
      const x = ws(s);
      if (!x) return s;
      if (t === 'A') { const h = abs(n.getAttribute('href') || ''); return h && h.indexOf('javascript:') !== 0 ? '[' + x + '](' + h + ')' : s; }
      if (t === 'STRONG' || t === 'B') return '**' + x + '**';
      if (t === 'EM' || t === 'I') return '*' + x + '*';
      if (t === 'CODE') return BT + x + BT;
      return s;
    };
    const list = (e, ind, lines) => {
      let i = 0;
      for (const li of e.children) {
        if (li.tagName.toUpperCase() !== 'LI' || gone(li)) continue;
        i++;
        let s = '';
        const nested = [];
        for (const c of li.childNodes) { if (c.nodeType === 1 && /^(UL|OL)$/.test(c.tagName.toUpperCase())) nested.push(c); else s += inl(c); }
        const x = ws(s);
        if (x) lines.push(ind + (e.tagName.toUpperCase() === 'OL' ? i + '. ' : '- ') + x);
        for (const k of nested) list(k, ind + '  ', lines);
      }
    };
    const walk = (e, out) => {
      let buf = '';
      const flush = () => { const x = ws(buf); if (x) out.push(x); buf = ''; };
      for (const n of e.childNodes) {
        if (n.nodeType === 3) { buf += col(n.nodeValue); continue; }
        if (n.nodeType !== 1 || gone(n)) continue;
        const t = n.tagName.toUpperCase();
        if (!BLOCK.test(t)) { buf += gap(n) + inl(n) + gap(n); continue; }
        flush();
        block(n, t, out);
      }
      flush();
    };
    const block = (n, t, out) => {
      if (/^H[1-6]$/.test(t)) { const x = ws(inl(n)); if (x) out.push('#'.repeat(+t[1]) + ' ' + x); return; }
      if (t === 'UL' || t === 'OL') { const L = []; list(n, '', L); if (L.length) out.push(L.join(NL)); return; }
      if (t === 'PRE') { const x = (n.textContent || '').trim().slice(0, 20000); if (x) out.push(BT + BT + BT + NL + x + NL + BT + BT + BT); return; }
      if (t === 'HR') { out.push('---'); return; }
      if (t === 'BLOCKQUOTE') { const sub = []; walk(n, sub); if (sub.length) out.push(sub.join(NL + NL).split(NL).map((l) => '> ' + l).join(NL)); return; }
      if (t === 'VIDEO') {
        const so = n.querySelector('source');
        const s = abs(n.currentSrc || n.getAttribute('src') || (so ? so.getAttribute('src') : '') || '');
        const p = abs(n.getAttribute('poster') || '');
        if (s || p) out.push('[video](' + (s || p) + ')' + (s && p ? ' poster: ' + p : ''));
        return;
      }
      if (t === 'TABLE') {
        const rows = [...n.querySelectorAll('tr')].slice(0, 200).map((tr) => [...tr.children].filter((c) => /^(TD|TH)$/.test(c.tagName.toUpperCase())).map((c) => ws(inl(c)).split('|').join('/'))).filter((r) => r.length);
        const w = Math.max(0, ...rows.map((r) => r.length));
        if (w) { const L = rows.map((r) => '| ' + r.concat(Array(w - r.length).fill('')).join(' | ') + ' |'); L.splice(1, 0, '|' + ' --- |'.repeat(w)); out.push(L.join(NL)); }
        return;
      }
      walk(n, out);
    };
    const meta = (k) => { const m = document.querySelector('meta[name="' + k + '"], meta[property="' + k + '"]'); return m ? ws(m.getAttribute('content') || '') : ''; };
    const can = document.querySelector('link[rel="canonical"]');
    const fm = ['---'];
    const put = (k, v) => { if (v) fm.push(k + ': ' + JSON.stringify(v)); };
    put('title', ws(document.title)); put('url', location.href); put('description', meta('description') || meta('og:description'));
    put('og_image', abs(meta('og:image'))); put('canonical', can ? abs(can.getAttribute('href') || '') : ''); put('language', document.documentElement.lang);
    fm.push('---');
    const out = [];
    if (document.body) walk(document.body, out);
    let md = fm.join(NL) + NL + NL + out.join(NL + NL) + NL;
    if (md.length > 400000) md = md.slice(0, 400000);
    return JSON.stringify({ md });
  };
  window.__rvStructure = async () => {
    window.scrollTo(0, 0); await sleep(250);
    const out = { sections: [], type: [], comps: [], tokens: {}, texts: { headings: [], buttons: [] } };
    const seeable = (e) => { const r = e.getBoundingClientRect(); if (r.width < 4 || r.height < 4) return false; const c = getComputedStyle(e); return c.display !== 'none' && c.visibility !== 'hidden'; };
    const txt = (e) => (e.innerText || e.textContent || '').replace(/\s+/g, ' ').trim();
    const f1 = (s) => s.split(',')[0].trim().replace(/["']/g, '');
    const bgOf = (c) => { const bi = c.backgroundImage; if (bi && bi !== 'none') return bi.startsWith('url') ? 'gambar' : bi.slice(0, 60); return c.backgroundColor; };
    const SKIP = /^(SCRIPT|STYLE|LINK|NOSCRIPT|TEMPLATE|META)$/;
    const kidsOf = (h) => [...h.children].filter((c) => !SKIP.test(c.tagName) && seeable(c));
    const docH = Math.max(document.documentElement.scrollHeight, window.innerHeight);
    const yOf = (e) => e.getBoundingClientRect().top + window.scrollY;
    let host = document.body;
    const side = [];
    for (let d = 0; d < 12; d++) {
      const k = kidsOf(host);
      const big = k.filter((c) => c.getBoundingClientRect().height >= docH * 0.6 && kidsOf(c).length);
      if (big.length !== 1) break;
      for (const c of k) if (c !== big[0]) side.push(c);
      host = big[0];
    }
    const secList = [...kidsOf(host), ...side].sort((a, b) => yOf(a) - yOf(b));
    const isFG = (cx) => cx.display.indexOf('grid') >= 0 || cx.display.indexOf('flex') >= 0;
    const ncol = (s) => (s === 'none' ? 0 : s.replace(/\[[^\]]*\]/g, ' ').trim().split(/\s+/).filter(Boolean).length);
    const lay = (x) => { const cx = getComputedStyle(x); const g = cx.display.indexOf('grid') >= 0; return (g ? 'grid ' + (ncol(cx.gridTemplateColumns) || 1) + ' kolom (trek pertama ' + (cx.gridTemplateColumns.replace(/\[[^\]]*\]/g, ' ').trim().split(/\s+/)[0] || '-') + ', lebar elemen ' + Math.round(x.getBoundingClientRect().width) + 'px)' : 'flex ' + cx.flexDirection) + ', ' + kidsOf(x).length + ' anak, gap ' + cx.rowGap + '/' + cx.columnGap + ', rata ' + cx.justifyContent + '/' + cx.alignItems + (cx.maxWidth !== 'none' ? ', lebar maks ' + cx.maxWidth : ''); };
    const cntIn = (e, s) => [...e.querySelectorAll(s)].slice(0, 500).filter(seeable).length;
    for (const e of secList.slice(0, 40)) {
      const r = e.getBoundingClientRect(), c = getComputedStyle(e), h = e.querySelector('h1,h2,h3');
      out.sections.push(sel(e) + ' | tinggi ' + Math.round(r.height) + 'px | y ' + Math.round(r.top + window.scrollY) + ' | display ' + c.display + (c.position !== 'static' ? ' ' + c.position : '') + ' | latar ' + bgOf(c) + ' | padding ' + c.paddingTop + ' ' + c.paddingLeft + ' | anak ' + e.children.length + (h ? ' | judul "' + txt(h).slice(0, 50) + '"' : '')
        + ' | isi judul ' + cntIn(e, 'h1,h2,h3') + ', paragraf ' + cntIn(e, 'p') + ', gambar ' + cntIn(e, 'img,picture,video,svg,canvas') + ', tombol ' + cntIn(e, 'button,[role="button"]') + ', tautan ' + cntIn(e, 'a')
        + (() => { const inner = [e, ...e.querySelectorAll('*')].slice(0, 400).find((x) => isFG(getComputedStyle(x)) && kidsOf(x).length >= 2); return inner ? ' | tata letak ' + lay(inner) : ''; })());
    }
    for (const t of ['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'p', 'a', 'button', 'li', 'label', 'small']) {
      const g = new Map();
      let n = 0;
      for (const e of document.querySelectorAll(t)) {
        if (n++ > 300) break;
        if (!txt(e) || !seeable(e)) continue;
        const c = getComputedStyle(e);
        bump(g, [f1(c.fontFamily), c.fontSize, c.fontWeight, c.lineHeight, c.letterSpacing, c.color, c.textTransform === 'none' ? '' : c.textTransform].join(' | '));
      }
      for (const [k, v] of [...g].sort((a, b) => b[1] - a[1]).slice(0, 2)) {
        const p = k.split(' | ');
        out.type.push(t + ' | ' + p[0] + ' | ' + p[1] + ' | berat ' + p[2] + ' | tinggi baris ' + p[3] + ' | jarak huruf ' + p[4] + ' | warna ' + p[5] + (p[6] ? ' | ' + p[6] : '') + ' | x' + v);
      }
    }
    const all = (s) => [...document.querySelectorAll(s)];
    const grp = (list, keyFn, lab, n) => {
      const m = new Map(), ex = new Map();
      for (const e of list.slice(0, 300)) { if (!seeable(e)) continue; const k = keyFn(getComputedStyle(e)); bump(m, k); if (!ex.has(k)) ex.set(k, txt(e).slice(0, 30)); }
      for (const [k, v] of [...m].sort((a, b) => b[1] - a[1]).slice(0, n)) out.comps.push(lab + ' | ' + k + ' | x' + v + (ex.get(k) ? ' | contoh: ' + ex.get(k) : ''));
    };
    const box = (c) => 'latar ' + bgOf(c) + ' | warna ' + c.color + ' | radius ' + c.borderTopLeftRadius + ' | padding ' + c.paddingTop + ' ' + c.paddingLeft + ' | border ' + c.borderTopWidth + ' ' + c.borderTopStyle + ' ' + c.borderTopColor + ' | bayangan ' + c.boxShadow.slice(0, 70) + ' | font ' + c.fontSize + '/' + c.fontWeight;
    const BTN = 'button, [role="button"], input[type="submit"], a[class*="btn"], a[class*="button"], a[class*="cta"]';
    grp(all(BTN), box, 'tombol', 4);
    grp(all('[class*="card"], article'), (c) => 'latar ' + bgOf(c) + ' | radius ' + c.borderTopLeftRadius + ' | padding ' + c.paddingTop + ' ' + c.paddingLeft + ' | border ' + c.borderTopWidth + ' ' + c.borderTopColor + ' | bayangan ' + c.boxShadow.slice(0, 70), 'kartu', 3);
    grp(all('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]), textarea, select'), box, 'input', 2);
    grp(all('nav, header'), (c) => 'latar ' + bgOf(c) + ' | posisi ' + c.position + ' | backdrop ' + (c.backdropFilter || 'none'), 'bar atas', 2);
    const FP = ['outlineStyle', 'outlineWidth', 'outlineColor', 'outlineOffset', 'boxShadow', 'borderTopColor', 'backgroundColor', 'color', 'textDecorationLine'];
    const FN = ['outline', 'tebal outline', 'warna outline', 'jarak outline', 'bayangan', 'warna border', 'latar', 'warna teks', 'garis bawah'];
    const fdiff = new Map();
    let ftested = 0;
    for (const e of all(BTN + ', input:not([type="hidden"]), textarea, select, a[href]').filter(seeable).slice(0, 15)) {
      const a = FP.map((p) => getComputedStyle(e)[p]);
      e.focus({ preventScroll: true });
      if (document.activeElement !== e) continue;
      ftested++;
      await sleep(150);
      const b = FP.map((p) => getComputedStyle(e)[p]);
      e.blur();
      const ch = [];
      FN.forEach((n, i) => { if (a[i] !== b[i]) ch.push(n + ' ' + String(a[i]).slice(0, 40) + ' -> ' + String(b[i]).slice(0, 40)); });
      if (ch.length) bump(fdiff, e.tagName.toLowerCase() + ' | ' + ch.join('; '));
    }
    for (const [k, v] of [...fdiff].sort((x, y) => y[1] - x[1]).slice(0, 4)) out.comps.push('fokus | ' + k + ' | x' + v + ' dari ' + ftested + ' diuji');
    if (ftested && !fdiff.size) out.comps.push('fokus | tidak ada perubahan gaya | ' + ftested + ' elemen diuji');
    const rad = new Map(), sh = new Map(), gp = new Map(), mw = new Map(), gr = new Map(), pd = new Map();
    for (const e of [...document.querySelectorAll('body *')].slice(0, 3000)) {
      const c = getComputedStyle(e);
      if (c.borderTopLeftRadius !== '0px') bump(rad, c.borderTopLeftRadius);
      if (c.boxShadow !== 'none') bump(sh, c.boxShadow.slice(0, 80));
      const fg = c.display.indexOf('flex') >= 0 || c.display.indexOf('grid') >= 0;
      if (fg && c.columnGap !== 'normal' && c.columnGap !== '0px') bump(gp, c.columnGap);
      if (c.maxWidth !== 'none' && parseFloat(c.maxWidth) >= 480) bump(mw, c.maxWidth);
      if (c.display.indexOf('grid') >= 0 && c.gridTemplateColumns !== 'none') bump(gr, ncol(c.gridTemplateColumns) + ' kolom, gap ' + c.rowGap + '/' + c.columnGap);
      if (c.paddingTop !== '0px') bump(pd, c.paddingTop);
    }
    out.tokens = { radius: top(rad, 8), shadow: top(sh, 5), gap: top(gp, 8), maxw: top(mw, 5), grid: top(gr, 6), padding: top(pd, 8) };
    const seenH = new Set();
    for (const e of all('h1, h2, h3')) { const s = txt(e).slice(0, 80); if (s && !seenH.has(s) && out.texts.headings.length < 20 && seeable(e)) { seenH.add(s); out.texts.headings.push(s); } }
    const seenB = new Set();
    for (const e of all(BTN)) { const s = txt(e).slice(0, 40); if (s && !seenB.has(s) && out.texts.buttons.length < 20 && seeable(e)) { seenB.add(s); out.texts.buttons.push(s); } }
    return JSON.stringify(out);
  };
  const TP = ['outlineStyle', 'outlineWidth', 'outlineColor', 'outlineOffset', 'boxShadow', 'borderTopColor', 'backgroundColor', 'color', 'textDecorationLine'];
  const TN = ['outline', 'tebal outline', 'warna outline', 'jarak outline', 'bayangan', 'warna border', 'latar', 'warna teks', 'garis bawah'];
  let tabPrev = null, tabLog = [];
  const tprops = (e) => { const c = getComputedStyle(e); return TP.map((p) => c[p]); };
  const tcmp = (p, now) => {
    const ch = [];
    TN.forEach((n, i) => {
      if (i >= 1 && i <= 3 && (p.props[0] === 'none' || now[0] === 'none')) return;
      if (p.props[i] !== now[i]) ch.push(n + ' ' + String(now[i]).slice(0, 40) + ' -> ' + String(p.props[i]).slice(0, 40));
    });
    tabLog.push({ sel: sel(p.e), tag: p.e.tagName.toLowerCase(), fv: p.fv, ch });
  };
  window.__rvTabReset = () => {
    tabPrev = null; tabLog = [];
    window.scrollTo(0, 0);
    if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur();
    return 'ok';
  };
  window.__rvTab = () => {
    const cur = document.activeElement;
    if (tabPrev && tabPrev.e !== cur) {
      if (tabPrev.e.isConnected) tcmp(tabPrev, tprops(tabPrev.e));
      tabPrev = null;
    }
    if (!tabPrev && cur && cur !== document.body && cur !== document.documentElement) {
      tabPrev = { e: cur, props: tprops(cur), fv: cur.matches(':focus-visible') };
    }
    return sel(cur);
  };
  window.__rvTabFinal = async () => {
    if (tabPrev && tabPrev.e.isConnected) {
      const e = tabPrev.e;
      e.blur();
      await sleep(250);
      tcmp(tabPrev, tprops(e));
    }
    window.scrollTo(0, 0);
    const g = new Map();
    let fvN = 0;
    for (const t of tabLog) {
      if (t.fv) fvN++;
      if (t.ch.length) bump(g, t.tag + ' | ' + t.ch.join('; '));
    }
    const rows = [...g].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => k + ' | x' + v + ' dari ' + tabLog.length);
    return JSON.stringify({ n: tabLog.length, fv: fvN, rows, seq: tabLog.slice(0, 25).map((t) => t.sel) });
  };
  return 'ok';
})()
"""


KF_RE = re.compile(r"@(?:-webkit-|-moz-)?keyframes\s+([\w-]+)\s*\{")
ROOT_RE = re.compile(r"(?:^|[},\s])(?::root|html|body)\s*\{([^{}]*)\}")
VAR_RE = re.compile(r"(--[\w-]+)\s*:\s*([^;]+);?")
CSS_COUNTS = {
    "transition": re.compile(r"(?<![\w-])transition(?:-property|-duration)?\s*:"),
    "animation": re.compile(r"(?<![\w-])animation(?:-name)?\s*:"),
    "timeline": re.compile(r"(?<![\w-])(?:animation-timeline|scroll-timeline|view-timeline)(?:-name)?\s*:"),
    "sticky": re.compile(r"position\s*:\s*sticky"),
    "snap": re.compile(r"scroll-snap-type\s*:"),
    "smooth": re.compile(r"scroll-behavior\s*:\s*smooth"),
    "willChange": re.compile(r"will-change\s*:"),
    "backdrop": re.compile(r"backdrop-filter\s*:"),
    "clip": re.compile(r"clip-path\s*:"),
}


def _block(text: str, start: int) -> str:
    depth, i = 1, start
    while i < len(text) and depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start : i - 1]


def _sheet_texts(cdp: _Cdp) -> list[str]:
    """Stylesheet source via CDP: works for cross-origin sheets that the CSSOM refuses to read."""
    out, total = [], 0
    for sid in cdp.sheets[:120]:
        try:
            text = cdp.call("CSS.getStyleSheetText", styleSheetId=sid).get("text", "")
        except RuntimeError:
            continue
        total += len(text)
        if total > 6_000_000:
            break
        out.append(text)
    return out


def _merge_css(prep: dict, texts: list[str]) -> dict:
    kf = list(prep.get("keyframes") or [])
    names = {k["name"] for k in kf}
    rules = dict(prep.get("rules") or {})
    found = {k: 0 for k in CSS_COUNTS}
    vars_ = dict(prep.get("vars") or {})
    for text in texts:
        for m in KF_RE.finditer(text):
            if m.group(1) not in names and len(kf) < 80:
                names.add(m.group(1))
                kf.append({"name": m.group(1), "frames": re.sub(r"\s+", " ", _block(text, m.end()))[:500]})
        for key, rx in CSS_COUNTS.items():
            found[key] += len(rx.findall(text))
        for m in ROOT_RE.finditer(text):
            for name, value in VAR_RE.findall(m.group(1)):
                if name not in vars_ and len(vars_) < 60:
                    vars_[name] = value.strip()[:60]
    for key, n in found.items():
        rules[key] = max(int(rules.get(key, 0)), n)
    prep.update(keyframes=kf, rules=rules, vars=vars_, cssFromText=len(texts))
    return prep


COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
HOVER_RE = re.compile(r"([^{}]*:hover[^{}]*)\{([^{}]*)\}")


def _hover_rules(texts: list[str]) -> list[str]:
    """Rules written with :hover in the CSS source (regex, so approximate)."""
    out, seen = [], set()
    for text in texts:
        for m in HOVER_RE.finditer(COMMENT_RE.sub("", text)):
            sel = re.sub(r"\s+", " ", m.group(1)).strip()
            body = re.sub(r"\s+", " ", re.sub(r"url\([^)]*\)", "url(...)", m.group(2))).strip()
            if not body or (sel, body) in seen:
                continue
            seen.add((sel, body))
            out.append(f"{sel[:100]} {{ {_short(body, 300)} }}")
            if len(out) >= 120:
                return out
    return out


def find_browser() -> str | None:
    env = os.environ.get("REVENGINE_BROWSER", "")
    if env and Path(env).is_file():
        return env
    for var in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        root = os.environ.get(var, "")
        for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            if root and (Path(root) / rel).is_file():
                return str(Path(root) / rel)
    return shutil.which("msedge") or shutil.which("chrome")


class _Cdp:
    def __init__(self, url: str) -> None:
        try:
            import websocket
        except ImportError as exc:
            raise RuntimeError("Library websocket-client belum terpasang: pip install websocket-client") from exc
        self._ws_mod = websocket
        self.ws = websocket.create_connection(url, timeout=CALL_TIMEOUT, suppress_origin=True)
        self.n = 0
        self.events: list[str] = []
        self.status = 0
        self.sheets: list[str] = []

    def _note(self, msg) -> None:
        self.events.append(msg["method"])
        p = msg.get("params") or {}
        if msg["method"] == "CSS.styleSheetAdded" and len(self.sheets) < 300:
            sid = (p.get("header") or {}).get("styleSheetId")
            if sid:
                self.sheets.append(sid)
        if msg["method"] == "Network.responseReceived" and p.get("type") == "Document" and not self.status:
            self.status = int((p.get("response") or {}).get("status") or 0)

    def _read(self, timeout: float):
        self.ws.settimeout(timeout)
        try:
            return json.loads(self.ws.recv())
        except self._ws_mod.WebSocketTimeoutException:
            return None

    def call(self, method: str, **params):
        self.n += 1
        mine = self.n
        self.ws.send(json.dumps({"id": mine, "method": method, "params": params}))
        while True:
            msg = self._read(CALL_TIMEOUT)
            if msg is None:
                raise TimeoutError(f"{method}: tidak ada jawaban dari browser")
            if msg.get("id") == mine:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error'].get('message')}")
                return msg.get("result", {})
            if "method" in msg:
                self._note(msg)

    def wait(self, event: str, seconds: float) -> bool:
        end = time.time() + seconds
        while event not in self.events and time.time() < end:
            msg = self._read(0.5)
            if msg and "method" in msg:
                self._note(msg)
        return event in self.events

    def js(self, expression: str):
        r = self.call("Runtime.evaluate", expression=expression, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            raise RuntimeError((d.get("exception") or {}).get("description") or d.get("text", "kesalahan JavaScript"))
        return r["result"].get("value")

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _target_ws(port: int) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    end = time.time() + 20
    while time.time() < end:
        try:
            with opener.open(f"http://127.0.0.1:{port}/json/list", timeout=2) as r:
                for t in json.load(r):
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        return t["webSocketDebuggerUrl"]
        except (OSError, ValueError):
            pass
        time.sleep(0.3)
    raise RuntimeError("Browser tidak merespons dalam 20 detik")


def _shot(cdp: _Cdp) -> bytes:
    return base64.b64decode(cdp.call("Page.captureScreenshot", format="png")["data"])


def capture_full(url: str, allow_local: bool = False, settle: float = 1.5) -> tuple[Report, dict[str, bytes], list[str]]:
    website.check_url(url, allow_local)
    exe = find_browser()
    if not exe:
        raise ValueError("Edge atau Chrome tidak ditemukan. Isi variabel lingkungan REVENGINE_BROWSER dengan path msedge.exe.")
    profile = tempfile.mkdtemp(prefix="revengine-web-")
    port = _free_port()
    proc = subprocess.Popen(
        [exe, "--headless=new", f"--remote-debugging-port={port}", "--remote-allow-origins=*", f"--user-data-dir={profile}",
         "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--mute-audio", "--hide-scrollbars",
         "--window-size=1366,768", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    cdp: _Cdp | None = None
    try:
        cdp = _Cdp(_target_ws(port))
        cdp.call("Page.enable")
        cdp.call("Network.enable")
        try:
            cdp.call("DOM.enable")
            cdp.call("CSS.enable")
        except RuntimeError:
            pass
        ua = cdp.call("Browser.getVersion").get("userAgent", "").replace("Headless", "")
        if ua:
            cdp.call("Emulation.setUserAgentOverride", userAgent=ua)
        cdp.call("Emulation.setDeviceMetricsOverride", width=1366, height=768, deviceScaleFactor=1, mobile=False)
        try:
            cdp.call("Browser.setDownloadBehavior", behavior="deny")
        except RuntimeError:
            pass
        cdp.call("Page.addScriptToEvaluateOnNewDocument", source=HOOK)
        nav = cdp.call("Page.navigate", url=url)
        if nav.get("errorText"):
            cdp.wait("Page.loadEventFired", 1)
            code = f" (HTTP {cdp.status})" if cdp.status else ""
            raise ValueError(f"Browser gagal membuka halaman: {nav['errorText']}{code}")
        cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
        time.sleep(settle)
        cdp.js(DEFS)
        prep = json.loads(cdp.js("window.__rvPrep()"))
        texts = _sheet_texts(cdp)
        if prep.get("blockedSheets"):
            prep = _merge_css(prep, texts)
        prep["hoverRules"] = _hover_rules(texts)
        try:
            structure = json.loads(cdp.js("window.__rvStructure()"))
        except (RuntimeError, TimeoutError, ValueError):
            structure = None
        try:
            ui_tree = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
        except (RuntimeError, TimeoutError, ValueError):
            ui_tree = ""
        landed = str(cdp.js("location.href") or url)
        vh, height = max(int(prep.get("vh") or 768), 1), int(prep.get("scrollHeight") or 0)
        max_y = max(height - vh, 0)
        count = min(MAX_STEPS, math.ceil(max_y / (vh * 0.7)) + 1) if max_y else 1
        ys = [min(int(i * vh * 0.7), max_y) for i in range(count)]
        marks = {0, count // 2, count - 1}
        screen = os.environ.get("REVENGINE_UI_LAYAR", "").strip()
        target = None
        if screen:
            target = _screen_target(cdp, screen, max_y)
            if target is None:
                raise ValueError("REVENGINE_UI_LAYAR tidak dikenali: isi footer, atas, y:<angka>, atau teks:<kata di layar itu>")
            ys = sorted({0, target})
            marks = {0, len(ys) - 1}
        steps: list[dict] = []
        shots: dict[str, bytes] = {}
        scroll_trees: list[str] = []
        for i, y in enumerate(ys):
            steps.append(json.loads(cdp.js(f"window.__rvStep({y})")))
            try:
                scroll_trees.append(json.loads(cdp.js("window.__rvUiTree()")).get("tree", ""))
            except (RuntimeError, TimeoutError, ValueError):
                pass
            if i in marks:
                shots[f"{i + 1:02d}-y{y}.png"] = _shot(cdp)
        final = json.loads(cdp.js("window.__rvFinal()"))
        try:
            markdown_text = json.loads(cdp.js("window.__rvMarkdown()")).get("md", "")
        except (RuntimeError, TimeoutError, ValueError):
            markdown_text = ""
        hovers: list[dict] = []
        try:
            targets = json.loads(cdp.js("window.__rvHoverTargets()"))
            for t in ([] if target is not None else targets):
                aim = json.loads(cdp.js(f"window.__rvHoverAim({t['i']})"))
                if not aim:
                    continue
                cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=1, y=1)
                time.sleep(max(0.25, float(t.get("wait", 450)) / 1000))
                cdp.js(f"window.__rvHoverBefore({t['i']})")
                cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=aim["x"], y=aim["y"])
                time.sleep(float(t.get("wait", 450)) / 1000)
                hovers.append(json.loads(cdp.js(f"window.__rvHoverAfter({t['i']})")))
        except (RuntimeError, TimeoutError, ValueError):
            pass
        try:
            cdp.js("window.scrollTo({ top: 0, behavior: 'instant' })")
        except (RuntimeError, TimeoutError):
            pass
        try:
            cdp.call("Emulation.setFocusEmulationEnabled", enabled=True)
        except RuntimeError:
            pass
        try:
            cdp.js("window.__rvTabReset()")
            for _ in range(0 if target is not None else 20):
                for kind in ("keyDown", "keyUp"):
                    cdp.call("Input.dispatchKeyEvent", type=kind, key="Tab", code="Tab", windowsVirtualKeyCode=9)
                time.sleep(0.25)
                cdp.js("window.__rvTab()")
            tab = json.loads(cdp.js("window.__rvTabFinal()"))
            if structure is not None and tab.get("n"):
                structure["tabfocus"] = tab
        except (RuntimeError, TimeoutError, ValueError):
            pass
        mobile = None
        try:
            if target is not None:
                raise ValueError("layar tunggal")
            cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
            cdp.events[:] = [e for e in cdp.events if e != "Page.loadEventFired"]
            nav = cdp.call("Page.navigate", url=landed)
            if nav.get("errorText"):
                raise ValueError(nav["errorText"])
            cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
            time.sleep(settle)
            cdp.js(DEFS)
            m_struct = json.loads(cdp.js("window.__rvStructure()"))
            meta = json.loads(cdp.js("JSON.stringify({vw: innerWidth, sw: document.documentElement.scrollWidth, h: Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0)})"))
            try:
                m_tree = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
            except (RuntimeError, TimeoutError, ValueError):
                m_tree = ""
            max_m = max(int(meta["h"]) - 844, 0)
            for n, y in enumerate(sorted({0, max_m // 2, max_m}), 1):
                cdp.js(f"window.scrollTo(0,{y})")
                time.sleep(0.5)
                shots[f"m{n}-y{y}.png"] = _shot(cdp)
            mobile = {"structure": m_struct, "meta": meta, "tree": m_tree}
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            mobile = None
        dark_diff = None
        try:
            if target is not None:
                raise ValueError("layar tunggal")
            cdp.call("Emulation.setDeviceMetricsOverride", width=1366, height=768, deviceScaleFactor=1, mobile=False)
            schemes = []
            for scheme in ("light", "dark"):
                cdp.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": scheme}])
                cdp.events[:] = [e for e in cdp.events if e != "Page.loadEventFired"]
                nav = cdp.call("Page.navigate", url=landed)
                if nav.get("errorText"):
                    raise ValueError(nav["errorText"])
                cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
                time.sleep(settle + 1.5)
                cdp.js(DEFS)
                schemes.append(json.loads(cdp.js("window.__rvUiTree()")).get("tree", ""))
            shots["dark-y0.png"] = _shot(cdp)
            dark_diff = _dark_diff(schemes[0], schemes[1])
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            dark_diff = None
        click_md: list[str] = []
        try:
            if target is not None:
                raise ValueError("layar tunggal")
            cdp.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}])
            click_md = _click_states(cdp, landed, settle)
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            click_md = []
        motion_md: list[str] = []
        try:
            if target is not None:
                motion_md = _screen_scan(cdp, landed, settle, target)
            else:
                motion_md = _motion_scan(cdp, landed, settle)
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            motion_md = []
        try:
            if target is None:
                motion_md = motion_md + _drag_scan(cdp, landed, settle)
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            pass
        mobile_click_md: list[str] = []
        try:
            if target is None:
                mobile_click_md = _mobile_click_states(cdp, landed, settle)
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            mobile_click_md = []
    finally:
        if cdp is not None:
            cdp.close()
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        shutil.rmtree(profile, ignore_errors=True)
    report = build_report(url, prep, steps, final, sorted(shots), hovers, structure=structure, mobile=mobile)
    report.markdown = markdown_text
    scroll_new = _scroll_new(ui_tree, scroll_trees)
    if target is not None:
        ui_tree = _tree_window(ui_tree, target, target + vh)
        scroll_new = _tree_window("\n".join(scroll_new), target, target + vh).splitlines()
    report.ui_md = _ui_markdown(url, prep, ui_tree, (mobile or {}).get("tree", ""), final, hovers, dark_diff)
    if scroll_new:
        report.ui_md += "\n".join(["", "## Desktop setelah digulir (baris yang baru muncul atau berubah saat halaman digulir: elemen yang dipasang belakangan dan animasi JavaScript)", "```"] + scroll_new + ["```", ""]) + "\n"
    if click_md:
        report.ui_md += "\n".join(click_md) + "\n"
    if motion_md:
        report.ui_md += "\n".join(motion_md) + "\n"
    if mobile_click_md:
        report.ui_md += "\n".join(mobile_click_md) + "\n"
    if landed.rstrip("/") != url.rstrip("/"):
        report.source_url = f"{url} (dialihkan ke {landed})"
    report.workdir = WORKSPACE / report.report_id
    return report, shots, list(prep.get("links") or [])


def capture(url: str, allow_local: bool = False, settle: float = 1.5) -> tuple[Report, dict[str, bytes]]:
    report, shots, _ = capture_full(url, allow_local, settle)
    return report, shots


def _site(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower().removeprefix("www.")


def _norm(url: str, hash_routes: bool = False) -> str:
    s = urllib.parse.urlsplit(url)
    frag = s.fragment if hash_routes and len(s.fragment) >= 2 and s.fragment.startswith(("/", "!/")) else ""
    return urllib.parse.urlunsplit((s.scheme, s.netloc.lower(), s.path or "/", s.query, frag))


def _canon(url: str) -> str:
    """Key that treats http/https, www, trailing slash and index.html/index.php as one page (Firecrawl generateURLPermutations)."""
    s = urllib.parse.urlsplit(url)
    path = re.sub(r"/index\.(?:html|php)$", "/", s.path or "/").rstrip("/") or "/"
    return s.netloc.lower().removeprefix("www.") + path + ("?" + s.query if s.query else "") + ("#" + s.fragment if s.fragment else "")


REJECT_TEXT = {
    "scheme": "bukan http/https (mailto, tel, dll.)",
    "external": "beda situs",
    "file": "berkas non-halaman (gambar, css, js, dll.)",
    "query": "URL punya query (?...)",
    "include": "path tidak cocok pola include",
    "exclude": "path cocok pola exclude",
    "depth": "melebihi kedalaman maksimal",
    "moved": "dialihkan ke situs lain",
    "social": "media sosial atau layanan (github, instagram, discord, dll.)",
    "pathdepth": "melebihi kedalaman jalur (jumlah segmen path)",
    "scope": "di luar scope jalur awal (backward crawling)",
    "robots": "diblokir robots.txt",
    "section": "anchor (#) ke halaman yang sudah dikenal",
    "parse": "URL tidak valid (tidak bisa dibaca)",
}

SOCIAL_HOSTS = ("facebook.com", "twitter.com", "linkedin.com", "instagram.com", "pinterest.com", "github.com", "calendly.com", "discord.gg", "discord.com")


def _path_depth(path: str) -> int:
    return len([s for s in path.split("/") if s and s not in ("index.php", "index.html")])


def _scope(start: str) -> tuple[str, str | None]:
    """(prefix, exact): the path a crawl stays under when it may not go backward (Firecrawl crawl_scope)."""
    path = urllib.parse.urlsplit(start).path or "/"
    if path.endswith("/"):
        return path, None
    cut = path.rfind("/") + 1
    if re.search(r"\.[A-Za-z0-9]{2,}$", path[cut:]):
        return path[:cut], None
    return path + "/", path


def _in_scope(path: str, scope: tuple[str, str | None]) -> bool:
    return path == scope[1] or path.startswith(scope[0])


def _reject(link: str, base: str, allow_query: bool = False, subdomains: bool = False) -> str:
    """Why a link is not worth visiting ('' = visit it)."""
    try:
        s = urllib.parse.urlsplit(link)
    except ValueError:
        return "parse"
    if s.scheme not in ("http", "https"):
        return "scheme"
    host, root = _site(link), _site(base)
    if host != root and not (subdomains and host.endswith("." + root)):
        return "social" if any(d in link for d in SOCIAL_HOSTS) else "external"
    if s.path.lower().endswith(SKIP_EXT):
        return "file"
    if s.query and not allow_query:
        return "query"
    return ""


def _crawlable(link: str, base: str) -> str:
    """Return the normalized link if it is a same-site page worth visiting, else ''."""
    return "" if _reject(link, base) else _norm(link)


def _compile(patterns) -> list:
    out = []
    for p in patterns or ():
        try:
            out.append(re.compile(p))
        except re.error as err:
            raise ValueError(f"Pola regex tidak valid '{p}': {err}") from None
    return out


def _path_reject(url: str, includes: list, excludes: list) -> str:
    path = urllib.parse.urlsplit(url).path or "/"
    if any(r.search(path) for r in excludes):
        return "exclude"
    if includes and not any(r.search(path) for r in includes):
        return "include"
    return ""


def _delay(robots) -> float:
    try:
        d = robots.crawl_delay("*") if robots is not None else None
        return min(float(d), 10.0) if d else 0.0
    except Exception:
        return 0.0


LOC_RE = re.compile(r"<loc>\s*(?:<!\[CDATA\[)?\s*(.*?)\s*(?:\]\]>)?\s*</loc>", re.S | re.I)
SITEMAP_MAX_URLS = 2000
SITEMAP_MAX_FILES = 25
SITEMAP_MAX_UNZIPPED = 20_000_000


class _SameSite(urllib.request.HTTPRedirectHandler):
    """Follow redirects only inside the same site."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(("http://", "https://")) or _site(newurl) != _site(req.full_url):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": website.USER_AGENT})
    with urllib.request.build_opener(_SameSite).open(req, timeout=10) as r:
        raw = r.read(2_000_000)
    if url.lower().split("?", 1)[0].endswith(".gz"):
        raw = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, SITEMAP_MAX_UNZIPPED)
    return raw.decode("utf-8", "replace")


def _same_http(link: str, start: str) -> bool:
    try:
        return urllib.parse.urlsplit(link).scheme in ("http", "https") and _site(link) == _site(start)
    except ValueError:
        return False


def _sitemap_urls(start: str, robots) -> list[str]:
    """Page URLs listed in the site's sitemap(s): robots.txt Sitemap lines plus /sitemap.xml; every index child and nested .xml/.xml.gz is followed (max 25 files); same site only."""
    p = urllib.parse.urlsplit(start)
    try:
        listed = list(robots.site_maps() or []) if robots is not None else []
    except Exception:
        listed = []
    todo = listed + [f"{p.scheme}://{p.netloc}/sitemap.xml"]
    done_maps: set[str] = set()
    urls: list[str] = []
    while todo and len(done_maps) < SITEMAP_MAX_FILES and len(urls) < SITEMAP_MAX_URLS:
        sm = todo.pop(0)
        if sm in done_maps or not _same_http(sm, start):
            continue
        done_maps.add(sm)
        try:
            text = _get(sm)
        except Exception:
            continue
        locs = [_unescape(m) for m in LOC_RE.findall(text)]
        index = "<sitemapindex" in text.lower()
        sub = [u for u in locs if index or u.lower().endswith((".xml", ".xml.gz"))]
        todo += sub
        urls += [u for u in locs if not index and u not in sub]
    return urls[:SITEMAP_MAX_URLS]


def _diverse(urls: list[str], k: int) -> list[str]:
    """Pick up to k URLs round-robin across the first path segment, so the sample covers different page types."""
    groups: dict[str, list[str]] = {}
    for u in urls:
        groups.setdefault(urllib.parse.urlsplit(u).path.strip("/").split("/", 1)[0], []).append(u)
    out: list[str] = []
    while len(out) < k and any(groups.values()):
        for g in groups.values():
            if g and len(out) < k:
                out.append(g.pop(0))
    return out


def _robots(url: str):
    p = urllib.parse.urlsplit(url)
    rp = urllib.robotparser.RobotFileParser()
    try:
        req = urllib.request.Request(f"{p.scheme}://{p.netloc}/robots.txt", headers={"User-Agent": website.USER_AGENT})
        with urllib.request.urlopen(req, timeout=10) as r:
            rp.parse(r.read(500_000).decode("utf-8", "replace").splitlines())
        return rp
    except Exception:
        return None


def _write_index(start: str, pages, skipped, failed, rejected=None, sitemap_count=None) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", _site(start) or "site")
    folder = WORKSPACE / f"{safe}-crawl"
    folder.mkdir(parents=True, exist_ok=True)
    lines = [f"# Crawl UI {safe}", f"Mulai dari: {start}", f"Halaman terbaca: {len(pages)}"]
    if sitemap_count is not None:
        lines.append(f"Sitemap: {sitemap_count} URL ditemukan")
    lines.append("")
    for report, where in pages:
        lines += [f"## {report.report_id}", f"Folder: {where}"]
        lines += [f"- {s.name}: {s.headline}" for s in report.sections if s.headline]
        lines.append("")
    if skipped:
        lines += ["Dilewati karena robots.txt:"] + [f"- {u}" for u in skipped] + [""]
    if failed:
        lines += ["Gagal dibuka:"] + [f"- {u}: {m}" for u, m in failed]
    if rejected:
        by: dict[str, list[str]] = {}
        for u, r in rejected.items():
            by.setdefault(r, []).append(u)
        lines += ["", "Link tidak dikunjungi (alasan: jumlah, contoh maks 5):"]
        for r, us in sorted(by.items(), key=lambda kv: -len(kv[1])):
            lines.append(f"- {REJECT_TEXT.get(r, r)}: {len(us)}")
            lines += [f"  - {u}" for u in us[:5]]
    path = folder / "index.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


_CLICK_SEL = r"""(() => {
  const q = 'button,[role=button],[role=tab],summary,[aria-expanded],[aria-controls]';
  const all = [];
  for (const e of document.querySelectorAll(q)) {
    if (e.closest('form') || e.closest('a[href]') || e.disabled) continue;
    const r = e.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    all.push(e);
  }
"""
_CLICK_LIST = _CLICK_SEL + r"""
  return JSON.stringify(all.slice(0, 16).map((e) => ({
    sel: e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (typeof e.className === 'string' && e.className.trim() ? '.' + e.className.trim().split(/\s+/).slice(0, 2).join('.') : ''),
    text: (e.textContent || e.getAttribute('aria-label') || '').trim().replace(/\s+/g, ' ').slice(0, 40)
  })));
})()"""


_CLICK_MORE = _CLICK_LIST.replace("all.slice(0, 16)", "all.slice(16, 30)")
_NEIGHBOR = r"""
  const e = all[IDX];
  let p = e.parentElement;
  let g = [];
  for (let d = 0; d < 5 && p; d++) {
    g = all.filter((x) => p.contains(x));
    if (g.length >= 2) break;
    p = p.parentElement;
  }
  if (g.length < 2) return '-1';
  const k = g.indexOf(e);
  return String(all.indexOf(g[k + 1] || g[k - 1]));
})()"""


_SCROLLS = r"""(() => JSON.stringify([...document.querySelectorAll('*')].filter((e) => e.scrollLeft > 0).slice(0, 10).map((e) => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + '.' + String(e.className).trim().split(/\s+/).slice(0, 2).join('.') + ' ' + Math.round(e.scrollLeft))))()"""


_MOUNT = r"""(async () => {
  const h = Math.max(document.documentElement.scrollHeight, innerHeight);
  for (let y = 0, n = 0; y < h && n < 40; y += Math.round(innerHeight * 0.8), n++) { window.scrollTo(0, y); await new Promise((r) => setTimeout(r, 120)); }
  window.scrollTo(0, 0);
  await new Promise((r) => setTimeout(r, 400));
  return 'ok';
})()"""


def _attr_text(raw: str) -> str:
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    return ", ".join(f"{k}={v}" for k, v in data.items())[:300]


def _click_states(cdp, landed: str, settle: float, more: bool = True) -> list[str]:
    def load() -> str:
        cdp.events[:] = [e for e in cdp.events if e != "Page.loadEventFired"]
        nav = cdp.call("Page.navigate", url=landed)
        if nav.get("errorText"):
            raise ValueError(nav["errorText"])
        cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
        time.sleep(settle + 1.0)
        cdp.js(DEFS)
        cdp.js(_MOUNT)
        cdp.js(_MOTION)
        return json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")

    base = load()
    rows = _repeated(base)
    cands = json.loads(cdp.js(_CLICK_LIST) or "[]")
    try:
        if more:
            cands += json.loads(cdp.js(_CLICK_MORE) or "[]")
    except (TypeError, ValueError):
        pass
    time.sleep(0.9)
    idle = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
    drift = tuple(_dark_diff(base, idle, 100000))
    out: list[str] = []
    results: list = []
    again: list = []
    for i, c in enumerate(cands):
        try:
            load()
            cdp.js(_CLICK_SEL + "  all[" + str(i) + "].scrollIntoView({block: 'center'}); return 'ok';\n})()")
            at = _attr_text(cdp.js(_CLICK_SEL + "  const e = all[" + str(i) + "]; const a = {}; for (const n of e.getAttributeNames()) { if (n !== 'style') a[n] = (e.getAttribute(n) || '').slice(0, 80); } return JSON.stringify(a);\n})()"))
            time.sleep(1.2)
            before = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
            time.sleep(1.0)
            settled = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
            local = drift + tuple(_dark_diff(before, settled, 100000))
            s0 = cdp.js(_SCROLLS)
            cdp.js("window.__rvMotionStart(1900, 100)")
            cdp.js(_CLICK_SEL + "  all[" + str(i) + "].click(); return 'ok';\n})()")
            time.sleep(1.2)
            after = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
            s1 = cdp.js(_SCROLLS)
            time.sleep(0.7)
            mo = _motion_lines(cdp.js("window.__rvMotionEnd()"))
            tx = _text_lines(cdp.js("window.__rvTextEnd()"))
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            continue
        noisy = {ln.strip().split(" [", 1)[0] for ln in local} | rows
        diff = [ln for ln in _dark_diff(before, after, 400, local) if ln.strip().split(" [", 1)[0] not in noisy][:60]
        if s0 != s1:
            diff.append(f"scrollLeft {s0} -> {s1}")
        results.append((c, diff, mo, tx, at))
        if not ("aria-pressed=true" in at or "aria-selected=true" in at) or len(cands) < 2:
            continue
        try:
            j = int(cdp.js(_CLICK_SEL + _NEIGHBOR.replace("IDX", str(i))))
            if j < 0 or j >= len(cands):
                again.append(({"sel": c.get("sel"), "text": str(c.get("text")) + " (tidak ada tombol tetangga)"}, [], [], [], ""))
                continue
            load()
            cdp.js(_CLICK_SEL + "  all[" + str(j) + "].scrollIntoView({block: 'center'}); all[" + str(j) + "].click(); return 'ok';\n})()")
            time.sleep(1.5)
            cdp.js(_CLICK_SEL + "  all[" + str(i) + "].scrollIntoView({block: 'center'}); return 'ok';\n})()")
            time.sleep(1.2)
            before2 = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
            cdp.js("window.__rvMotionStart(1900, 100)")
            cdp.js(_CLICK_SEL + "  all[" + str(i) + "].click(); return 'ok';\n})()")
            time.sleep(1.2)
            after2 = json.loads(cdp.js("window.__rvUiTree()")).get("tree", "")
            time.sleep(0.7)
            mo2 = _motion_lines(cdp.js("window.__rvMotionEnd()"))
            tx2 = _text_lines(cdp.js("window.__rvTextEnd()"))
        except (RuntimeError, TimeoutError, ValueError, KeyError) as exc:
            again.append(({"sel": c.get("sel"), "text": str(c.get("text")) + " (klik tetangga gagal: " + type(exc).__name__ + " " + str(exc)[:80] + ")"}, [], [], [], ""))
            continue
        diff2 = [ln for ln in _dark_diff(before2, after2, 400, local) if ln.strip().split(" [", 1)[0] not in noisy][:60]
        again.append(({"sel": c.get("sel"), "text": str(c.get("text")) + ' (setelah klik saudara "' + str(cands[j].get("text")) + '")'}, diff2, mo2, tx2, ""))
    def rk(ln: str) -> str:
        return re.sub(r"\[-?\d+,-?\d+ \d+x\d+\]", "[]", re.sub(r"\s\"[^\"]*\"$", "", ln.strip()))

    freq: dict[str, int] = {}
    for _, d, _m, _t, _a in results:
        for k in {rk(ln) for ln in d if not ln.startswith("scrollLeft")}:
            freq[k] = freq.get(k, 0) + 1
    common = {k for k, v in freq.items() if len(results) >= 4 and v >= max(4, len(results) // 3)}
    for c, d, m, t, a in results + again:
        d = [ln for ln in d if ln.startswith("scrollLeft") or rk(ln) not in common][:60]
        out.append(f"### {c.get('sel')} \"{c.get('text')}\"")
        if d:
            out += ["```"] + [ln[:200] for ln in d] + ["```"]
        else:
            out.append("tanpa perubahan pohon")
            if a:
                out.append("atribut tombol sebelum klik: " + a)
        if m:
            out += ["gerak (waktu ms: x,y LxT, o=opacity, T=translate, S=skala, R=rotasi perkiraan):", "```"] + m + ["```"]
        if t:
            out += ["teks berubah (waktu ms: teks):", "```"] + t + ["```"]
    if not out:
        return []
    head = ["", "## Klik terukur 1366x768 (button, role=button, role=tab, summary, aria-expanded/aria-controls; tanpa form dan link; muat ulang tiap klik; hanya baris pohon yang baru atau berubah, posisi dan teks isi diabaikan)"]
    return head + out + [""]


def _mobile_click_states(cdp, landed: str, settle: float) -> list[str]:
    cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
    out = _click_states(cdp, landed, settle, more=False)
    return [ln.replace("## Klik terukur 1366x768", "## Klik terukur Mobile 390x844", 1) if ln.startswith("## Klik terukur 1366x768") else ln for ln in out]


AI_HEADER = """# Tugas: buat ulang website ini persis

Di bawah ini hasil scan UI sebuah website: pohon elemen (selector [x,y lebarxtinggi] lalu properti), variabel CSS, keyframes, tampilan desktop 1366x768 dan mobile 390x844, beda mode gelap, reveal saat gulir, hover, dan hasil klik.

Aturan:
1. Bangun website dengan layout, ukuran, jarak, warna, font, bayangan, radius, animasi, reveal, hover, dan efek klik yang SAMA dengan data ini. Pakai angka dari data, jangan menebak.
2. Kerjakan bertahap: kerangka dan variabel CSS dulu, lalu satu section per langkah, lalu animasi dan interaksi, lalu mobile dan mode gelap.
3. Gambar: pakai URL src yang tertulis. Teks isi: ambil dari bagian "Teks isi halaman" di akhir.
4. Kalau ada nilai yang tidak ada di data, tanyakan dulu, jangan karang.
5. Baris "... +N sejenis: selector" berarti ada N elemen lagi dengan selector dan gaya identik. Ulangi komponen yang sama sebanyak itu. Isinya (teks, gambar) ambil dari bagian "Teks isi halaman".
6. Baris svg memuat viewBox, fill, dan path (atribut d). Pakai path itu apa adanya untuk logo dan ikon. "(terpotong)" berarti path tidak lengkap. "path sama dengan svg [x,y ...]" berarti ikonnya sama dengan svg di kotak itu. latar-gambar memuat URL aslinya; url(data:) berarti gambar tertanam yang tidak disalin.
7. Data TIDAK memuat: file font berlisensi (hanya nama) dan isi widget pihak ketiga (elemen kosong). Untuk itu pakai pengganti sederhana dan beri tahu apa yang kamu ganti.
8. Di bagian "Hover terukur", baris "anak" adalah elemen di dalam kartu atau pembungkus yang ikut berubah saat elemen itu di-hover, misalnya overlay yang muncul.
9. Bagian "Desktop setelah digulir" memuat elemen yang baru dipasang situs saat digulir; bangun juga elemen itu. Baris "N variasi lain selama gulir" berarti gaya elemen itu terus berubah karena JavaScript: tiru dengan animasi yang memakai nilai-nilai yang tertulis.
10. Di "Klik terukur", baris sesudah klik tombol mode (misalnya Coverflow, Ring, Grid) adalah posisi AKHIR tiap item pada mode itu. Bangun perpindahan antar mode dengan menganimasikan transform tiap item dari posisi mode lama ke posisi mode baru. Durasi dan lengkung gerak ada di ujung baris gerak sebagai "[sekitar N ms, kemajuan 25/50/75%: a/b/c]" (perkiraan dari sampel 100 ms): pakai itu untuk durasi dan cubic-bezier atau pegas. Kalau tidak ada, pakai transisi pegas yang halus dan sebutkan bahwa nilai itu pengganti.
11. Di baris gerak, nama dengan "+" (misalnya li+img) berarti elemen-elemen itu bergerak identik, dan "xN" berarti N elemen identik. Tiap baris dengan lintasan berbeda adalah elemen berbeda (misalnya kartu galeri ke-1, ke-2, dan seterusnya): beri tiap elemen lintasannya sendiri.
12. Bagian "Geser dan roda" memuat gerak item carousel atau ticker saat mouse ditekan lalu digeser ke kiri dan saat roda mouse horizontal. Baris "scrollLeft a -> b" adalah jarak gulir aslinya. Bangun carousel dengan drag, snap, dan roda yang menghasilkan perpindahan yang sama; "tanpa gerak" berarti aksi itu tidak mengubah apa pun.
13. Baris "ikut gerak x sama" memuat elemen yang bergerak sama persis di sumbu x dengan baris di atasnya (ukuran dan y-nya tertulis): bangun sebagai anak atau saudara elemen itu, bukan lintasan terpisah. Blok "teks berubah" dan "teks yang berubah" memuat isi teks tiap waktu (ketikan, hitungan angka, acak huruf): tiru urutan dan lamanya.
14. Baris "atribut tombol sebelum klik" memuat atribut tombol saat halaman baru dimuat (misalnya aria-pressed=true berarti mode itu sudah aktif sejak awal). Blok "(setelah klik saudara ...)" adalah klik pada tombol itu setelah mode lain dipilih: pakai untuk transisi masuk ke mode tersebut.
15. Bagian "Hover item menu" memuat gerak dan perubahan teks tiap item menu saat kursor masuk dan keluar (misalnya ScrambleText: huruf diacak lalu kembali): tiru urutan teks dan lamanya.
16. Bagian "Klik terukur Mobile 390x844" memuat hasil klik tombol pada layar ponsel (16 tombol pertama): bangun menu, modal, dan tab versi mobile dengan perubahan yang sama. Layar sentuh tidak punya hover, jadi tidak ada bagian hover mobile.
17. Di baris gerak, ukuran LxT hanya ditulis di sampel pertama dan di sampel yang ukurannya berubah; sampel tanpa ukuran memakai ukuran sampel sebelumnya dalam baris itu.
18. Bagian "Layar tunggal" berarti hanya satu layar halaman yang diukur: pohon sudah dipotong ke elemen di layar itu, dan gerak dicatat mulai saat layar itu dicapai lewat lompatan gulir (animasi masuk atau reveal). Bagian lain halaman, mobile, dan mode gelap sengaja tidak ada: jangan dikarang.
19. Blok "gerak saat digulir pelan" di bagian Layar tunggal adalah gerak elemen yang BERGERAK SENDIRI (bukan sekadar ikut tergulir) saat halaman dimuat ulang lalu digulir pelan ke layar itu, dan hanya yang posisinya menyentuh layar itu; y di baris adalah posisi di dokumen. Baris "posisi gulir sebenarnya" memetakan waktu ke scrollY: pakai untuk menentukan pada posisi gulir berapa reveal mulai dan apakah geraknya terikat gulir atau berbasis waktu.

"""


def _shrink_ui(text: str, min_len: int = 200) -> tuple[str, int, int]:
    """Replace a long ' | ' segment that already appeared in an earlier line with a short pointer; returns (text, segments replaced, characters saved)."""
    seen: dict[str, str] = {}
    out: list[str] = []
    count = saved = 0
    for line in text.split("\n"):
        parts = line.split(" | ") if len(line) >= min_len else []
        if len(parts) < 2:
            out.append(line)
            continue
        p0 = parts[0].strip()
        k = p0.find("]")
        head = p0[: k + 1] if k > 0 else p0[:40]
        for i in range(1, len(parts)):
            seg = parts[i]
            if len(seg) < min_len:
                continue
            if seg in seen:
                ptr = f"(sama dengan {seen[seg]})"
                saved += len(seg) - len(ptr)
                count += 1
                parts[i] = ptr
            else:
                seen[seg] = head
        out.append(" | ".join(parts))
    return "\n".join(out), count, saved


def _tree_parts(line: str):
    body = line.lstrip(" ")
    a = body.find(" [")
    if a <= 0:
        return None
    b = body.find("]", a)
    if b < 0:
        return None
    box, rest = body[a + 2:b], body[b + 1:]
    if " " not in box or not rest.startswith(" "):
        return None
    xy, wh = box.split(" ", 1)
    return line[:len(line) - len(body)], body[:a], xy, wh, rest


def _shrink_mobile(text: str, min_len: int = 60) -> tuple[str, int, int]:
    """In the Mobile tree, point lines whose properties equal a Desktop line to that line; returns (text, lines changed, characters saved)."""
    lines = text.split("\n")
    sect = ""
    desk: dict[str, str] = {}
    cdesk: dict[str, str] = {}
    count = saved = 0
    for i, line in enumerate(lines):
        if line.startswith("# ") or line.startswith("## "):
            sect = (
                "desktop" if line.startswith("## Desktop 1366x768")
                else "mobile" if line.startswith("## Mobile 390x844")
                else "clickd" if line.startswith("## Klik terukur 1366x768")
                else "clickm" if line.startswith("## Klik terukur Mobile 390x844")
                else ""
            )
            continue
        if not sect:
            continue
        p = _tree_parts(line)
        if p is None:
            continue
        ind, sel, xy, wh, rest = p
        key = sel + rest
        if sect == "desktop":
            desk.setdefault(key, xy)
        elif sect == "clickd":
            cdesk.setdefault(key, xy)
        elif len(rest) >= min_len and sect in ("mobile", "clickm"):
            if sect == "clickm" and key in cdesk:
                ref = f"klik Desktop [{cdesk[key]}]"
            elif key in desk:
                ref = f"Desktop [{desk[key]}]"
            else:
                continue
            new = f"{ind}{sel} [{xy} {wh}] (isi sama dengan {ref})"
            saved += len(line) - len(new)
            count += 1
            lines[i] = new
    return "\n".join(lines), count, saved


def _fold_clicks(text: str, min_run: int = 14, head: int = 10, tail: int = 2) -> tuple[str, int, int]:
    """In the click section, fold long runs of same-selector sibling lines (staggered strips and cells); returns (text, lines folded, characters saved)."""
    lines = text.split("\n")
    out: list[str] = []
    in_click = False
    folded = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("# ") or line.startswith("## "):
            in_click = line.startswith("## Klik terukur")
        p = _tree_parts(line) if in_click else None
        if p is None:
            out.append(line)
            i += 1
            continue
        j = i + 1
        while j < len(lines):
            q = _tree_parts(lines[j])
            if q is None or q[0] != p[0] or q[1] != p[1]:
                break
            j += 1
        if j - i >= min_run:
            n = j - i - head - tail
            out += lines[i:i + head]
            out.append(f"{p[0]}... +{n} sejenis: {p[1]} (pola sama, nilai beda; {head} baris pertama dan {tail} terakhir ditulis)")
            out += lines[j - tail:j]
            folded += n
        else:
            out += lines[i:j]
        i = j
    res = "\n".join(out)
    return res, folded, len(text) - len(res)


def ai_package(folder, out_dir) -> "Path":
    """Write one Markdown file (instruction + ui.md + page text) that an AI can use to rebuild the page."""
    from pathlib import Path

    folder, out_dir = Path(folder), Path(out_dir)
    ui, count, saved = _shrink_ui((folder / "ui.md").read_text(encoding="utf-8"))
    ui, mcount, _ = _shrink_mobile(ui)
    ui, kcount, _ = _fold_clicks(ui)
    page = folder / "page.md"
    note = ""
    if count:
        note = (
            f"\nCatatan ukuran: {count} segmen panjang berulang diringkas (hemat {saved // 1024} KB). "
            "Penunjuk \"(sama dengan <selector [kotak]>)\" berarti isi segmen itu sama persis dengan segmen pada baris ber-selector itu yang muncul lebih dulu; salin isinya dari sana.\n\n"
        )
    if mcount:
        note += (
            f"\nCatatan Mobile: {mcount} baris pohon Mobile yang propertinya sama persis dengan baris Desktop diringkas jadi "
            "\"(isi sama dengan Desktop [x,y])\": salin properti dari baris Desktop ber-selector dan posisi itu (\"klik Desktop\" = baris yang sama di bagian Klik terukur Desktop); kotak [x,y WxH] di baris Mobile tetap berlaku.\n\n"
        )
    if kcount:
        note += (
            f"\nCatatan Klik: {kcount} baris sejenis di bagian Klik terukur dilipat jadi \"... +N sejenis: selector\" "
            "(baris saudara dengan pola sama dan nilai bertahap, misalnya bilah tirai atau sel kisi): tiru polanya dari baris yang ditulis.\n\n"
        )
    text = AI_HEADER + note + ui
    if page.is_file():
        text += "\n\n# Teks isi halaman\n\n" + page.read_text(encoding="utf-8")
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{folder.name}-untuk-AI.md"
    target.write_text(text, encoding="utf-8")
    return target


def ui_stats(folder) -> str:
    """One-line summary of a saved ui.md: element counts per section, svg, hidden, clicks."""
    import re
    from pathlib import Path

    f = Path(folder) / "ui.md"
    if not f.is_file():
        return "ui.md tidak ada"
    box = re.compile(r"\[-?\d+,-?\d+ \d+x\d+\]")
    counts: dict[str, int] = {}
    svg = hidden = 0
    cur = ""
    for ln in f.read_text(encoding="utf-8").splitlines():
        if ln.startswith("## "):
            cur = ln[3:].split(" ", 1)[0]
            counts.setdefault(cur, 0)
            continue
        if re.match(r"^\s+svg ", ln):
            svg += 1
        if "visibility hidden" in ln:
            hidden += 1
        if cur in ("Reveal", "Hover"):
            counts[cur] += ln.startswith("- ")
        elif cur == "Klik":
            counts[cur] += ln.startswith("### ")
        elif cur and box.search(ln):
            counts[cur] += 1
    g = counts.get
    return (f"Desktop {g('Desktop', 0)} elemen | Mobile {g('Mobile', 0)} | mode gelap {g('Mode', 0)} baris beda | "
            f"reveal {g('Reveal', 0)} | hover {g('Hover', 0)} | klik {g('Klik', 0)} | svg {svg} | visibility hidden {hidden}")


_MOTION = r"""
(function () {
  var SKIP = {SCRIPT: 1, STYLE: 1, LINK: 1, META: 1, NOSCRIPT: 1, BR: 1};
  function nm(el) {
    var s = el.tagName.toLowerCase();
    var c = (el.getAttribute('class') || '').trim().split(/\s+/).filter(Boolean).slice(0, 2);
    return c.length ? s + '.' + c.join('.') : s;
  }
  function tf(v) {
    if (!v || v === 'none') return '';
    var m = v.match(/matrix(3d)?\(([^)]*)\)/);
    if (!m) return v.slice(0, 60);
    var a = m[2].split(',').map(parseFloat);
    var r = function (x) { return Math.round(x); };
    var d = 180 / Math.PI;
    if (m[1]) {
      var s = Math.sqrt(a[0] * a[0] + a[1] * a[1] + a[2] * a[2]) || 1;
      return 'T ' + r(a[12]) + ',' + r(a[13]) + ',' + r(a[14]) + ' S ' + (Math.round(s * 100) / 100)
        + ' R ' + r(Math.atan2(a[6], a[10]) * d) + ',' + r(Math.asin(Math.max(-1, Math.min(1, -a[2] / s))) * d) + ',' + r(Math.atan2(a[1], a[0]) * d);
    }
    var s2 = Math.sqrt(a[0] * a[0] + a[1] * a[1]);
    return 'T ' + r(a[4]) + ',' + r(a[5]) + ' S ' + (Math.round(s2 * 100) / 100) + ' R ' + r(Math.atan2(a[1], a[0]) * d);
  }
  function cp(cs) {
    var v = cs.clipPath;
    if (!v || v === 'none') return '';
    return ' C ' + v.replace(/-?\d+\.\d+/g, function (x) { return String(Math.round(parseFloat(x))); }).slice(0, 80);
  }
  function rd(cs) {
    var f = function (x) { return x.indexOf('%') >= 0 ? x : String(Math.round(parseFloat(x) || 0)); };
    var a = [cs.borderTopLeftRadius, cs.borderTopRightRadius, cs.borderBottomRightRadius, cs.borderBottomLeftRadius].map(f);
    if (a.every(function (x) { return x === '0'; })) return '';
    return ' B ' + (a.every(function (x) { return x === a[0]; }) ? a[0] : a.join(' '));
  }
  window.__rvMotionStart = function (ms, every) {
    var data = new Map();
    var tdata = new Map();
    window.__rvTextData = tdata;
    var t0 = performance.now();
    var mdata = new Map();
    window.__rvTextMut = mdata;
    window.__rvMutN = 0;
    function note(list) {
      var t = Math.round(performance.now() - t0), seen = new Set();
      for (var i = 0; i < list.length; i++) {
        var m = list[i];
        var el = m.type === 'characterData' ? m.target.parentElement : m.target;
        if (!el || el.nodeType !== 1 || seen.has(el)) continue;
        seen.add(el);
        window.__rvMutN++;
        if (SKIP[el.tagName] || el === document.body || el === document.documentElement || !el.firstElementChild) continue;
        var r = el.getBoundingClientRect();
        if (r.width < 1 || r.height < 1 || r.bottom < 0 || r.top > innerHeight || r.right < 0 || r.left > innerWidth) continue;
        var tx = (el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 60);
        var me = mdata.get(el);
        if (!me) { me = {n: nm(el), r: []}; mdata.set(el, me); }
        if (me.r.length < 400 && (!me.r.length || me.r[me.r.length - 1][1] !== tx)) me.r.push([t, tx]);
      }
    }
    if (window.__rvTextObs) window.__rvTextObs.disconnect();
    window.__rvTextObs = new MutationObserver(note);
    window.__rvTextNote = note;
    window.__rvTextObs.observe(document.body || document.documentElement, {childList: true, characterData: true, subtree: true});
    function tick() {
      var t = Math.round(performance.now() - t0), vh = innerHeight, vw = innerWidth;
      if (window.__rvDocY) { (window.__rvScrollLog = window.__rvScrollLog || []).push([t, Math.round(window.scrollY)]); }
      var all = document.body ? document.body.querySelectorAll('*') : [];
      for (var i = 0; i < all.length; i++) {
        var el = all[i];
        if (SKIP[el.tagName]) continue;
        if (el.tagName.toLowerCase() !== 'svg' && el.closest('svg')) continue;
        var r = el.getBoundingClientRect();
        if (r.width < 1 || r.height < 1 || r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw) continue;
        if (el.tagName.toLowerCase() !== 'svg') {
          var own = '';
          for (var cn = el.firstChild; cn; cn = cn.nextSibling) if (cn.nodeType === 3) own += cn.nodeValue;
          var tx = own.replace(/\s+/g, ' ').trim().slice(0, 60);
          var te = tdata.get(el);
          if (tx || te) {
            if (!te) { te = {n: nm(el), r: []}; tdata.set(el, te); }
            if (!te.r.length || te.r[te.r.length - 1][1] !== tx) te.r.push([t, tx]);
          }
        }
        var cs = getComputedStyle(el);
        var e = data.get(el);
        if (!e) { e = {n: nm(el), r: []}; data.set(el, e); }
        e.r.push([t, Math.round(r.left), Math.round(r.top + (window.__rvDocY ? window.scrollY : 0)), Math.round(r.width), Math.round(r.height), Math.round(parseFloat(cs.opacity) * 100) / 100, (tf(cs.transform) + cp(cs) + rd(cs)).trim()]);
      }
    }
    window.__rvMotionData = data;
    clearInterval(window.__rvMotionId);
    tick();
    window.__rvMotionId = setInterval(tick, every);
    setTimeout(function () { clearInterval(window.__rvMotionId); }, ms);
    return 'ok';
  };
  window.__rvMotionEnd = function () {
    var sc = null;
    if (window.__rvDocY && window.__rvScrollLog && window.__rvScrollLog.length) { sc = {}; window.__rvScrollLog.forEach(function (p) { sc[p[0]] = p[1]; }); }
    clearInterval(window.__rvMotionId);
    var out = [], pin = new Set(), cand = [];
    (window.__rvMotionData || new Map()).forEach(function (e, el) {
      var sig = {}, n = 0, d = 0, i, vsig = {}, vn = 0, rsig = {}, rc = 0;
      for (i = 0; i < e.r.length; i++) {
        var k = e.r[i].slice(1).join('|');
        if (!sig[k]) { sig[k] = 1; n++; }
        var rq = (String(e.r[i][6]).match(/(?:^| )[CB] .*$/) || [''])[0];
        if (!rsig[rq]) { rsig[rq] = 1; rc++; }
        if (sc) { var vk = [e.r[i][1], e.r[i][2] - (sc[e.r[i][0]] || 0), e.r[i][3], e.r[i][4], e.r[i][5], e.r[i][6]].join('|'); if (!vsig[vk]) { vsig[vk] = 1; vn++; } }
        if (i) d += Math.abs(e.r[i][1] - e.r[i - 1][1]) + Math.abs(e.r[i][2] - e.r[i - 1][2]) + Math.abs(e.r[i][3] - e.r[i - 1][3]) + Math.abs(e.r[i][4] - e.r[i - 1][4]);
      }
      var pn = !!(sc && window.__rvKeepPinned && n > 1 && vn === 1);
      if (n > 1 && (!sc || vn > 1 || pn)) {
        if (pn) pin.add(el);
        cand.push([el, pn, {n: e.n, d: d + (rc > 1 ? 100000 : 0), pin: pn, r: pn ? e.r.map(function (q) { return [q[0], q[1], q[2] - (sc[q[0]] || 0), q[3], q[4], q[5], q[6]]; }) : e.r}]);
      }
    });
    cand.forEach(function (c) { if (!c[1] || !c[0].parentElement || !pin.has(c[0].parentElement)) out.push(c[2]); });
    out.sort(function (a, b) { return b.d - a.d; });
    return JSON.stringify(out.slice(0, 300));
  };
  window.__rvTextEnd = function () {
    var out = [];
    if (window.__rvTextObs && window.__rvTextNote) { window.__rvTextNote(window.__rvTextObs.takeRecords()); window.__rvTextObs.disconnect(); }
    [window.__rvTextData, window.__rvTextMut].forEach(function (mp) {
      (mp || new Map()).forEach(function (e) { if (e.r.length > 1) out.push({n: e.n, r: e.r}); });
    });
    out.sort(function (a, b) { return b.r.length - a.r.length; });
    return JSON.stringify(out.slice(0, 40));
  };
  return 'ok';
})()
"""
_MOTION_POS = 10


_DRAG_SEL = r"""(() => {
  const vw = innerWidth;
  const all = [];
  for (const e of document.querySelectorAll('body *')) {
    if (!/^(hidden|auto|scroll|clip)$/.test(getComputedStyle(e).overflowX)) continue;
    const r = e.getBoundingClientRect();
    if (r.width < vw * 0.4 || r.height < 120 || r.height > 900) continue;
    let found = false;
    for (const k of e.querySelectorAll('ul,ol,div')) {
      const ch = k.children;
      if (ch.length < 3 || !/flex|grid/.test(getComputedStyle(k).display)) continue;
      const w0 = ch[0].getBoundingClientRect().width;
      if (w0 < 40 || w0 > r.width * 0.8) continue;
      let same = 0;
      for (const c of ch) if (Math.abs(c.getBoundingClientRect().width - w0) < w0 * 0.15) same++;
      if (same >= 3) { found = true; break; }
    }
    if (found) all.push(e);
  }
  const keep = all.filter((a) => !all.some((b) => b !== a && a.contains(b)));
  all.length = 0;
  all.push(...keep);
"""
_DRAG_LIST = _DRAG_SEL + r"""
  return JSON.stringify(all.slice(0, 6).map((e) => {
    const r = e.getBoundingClientRect();
    return {
      sel: e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (typeof e.className === 'string' && e.className.trim() ? '.' + e.className.trim().split(/\s+/).slice(0, 2).join('.') : ''),
      y: Math.round(r.top + scrollY), w: Math.round(r.width), h: Math.round(r.height)
    };
  }));
})()"""


def _drag_scan(cdp, landed: str, settle: float) -> list[str]:
    def load() -> None:
        cdp.events[:] = [e for e in cdp.events if e != "Page.loadEventFired"]
        nav = cdp.call("Page.navigate", url=landed)
        if nav.get("errorText"):
            raise ValueError(nav["errorText"])
        cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
        time.sleep(settle + 1.0)
        cdp.js(DEFS)
        cdp.js(_MOUNT)
        cdp.js(_MOTION)

    def mouse(kind: str, x: int, y: int, **kw) -> None:
        cdp.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, **kw)

    load()
    cands = json.loads(cdp.js(_DRAG_LIST) or "[]")
    out: list[str] = []
    for i, c in enumerate(cands):
        try:
            load()
            aim = _DRAG_SEL + "  const e = all[" + str(i) + "];\n  e.scrollIntoView({block: 'center', behavior: 'instant'});\n  const r = e.getBoundingClientRect();\n  return JSON.stringify({x: Math.round(r.left + r.width / 2), y: Math.round(Math.min(Math.max(r.top + r.height / 2, 10), innerHeight - 10)), w: Math.round(r.width)});\n})()"
            pos = json.loads(cdp.js(aim))
            x, y = int(pos["x"]), int(pos["y"])
            dx = min(int(pos["w"]) // 4, 300)
            time.sleep(1.0)
            s0 = cdp.js(_SCROLLS)
            cdp.js("window.__rvMotionStart(2200, 100)")
            mouse("mouseMoved", x + dx, y)
            mouse("mousePressed", x + dx, y, button="left", buttons=1, clickCount=1)
            for k in range(1, 9):
                mouse("mouseMoved", x + dx - 2 * dx * k // 8, y, button="left", buttons=1)
                time.sleep(0.04)
            mouse("mouseReleased", x - dx, y, button="left", clickCount=1)
            time.sleep(1.0)
            s1 = cdp.js(_SCROLLS)
            drag = _motion_lines(cdp.js("window.__rvMotionEnd()"), limit=12)
            cdp.js("window.__rvMotionStart(1900, 100)")
            mouse("mouseWheel", x, y, deltaX=dx * 2, deltaY=0)
            time.sleep(1.2)
            s2 = cdp.js(_SCROLLS)
            wheel = _motion_lines(cdp.js("window.__rvMotionEnd()"), limit=12)
        except (RuntimeError, TimeoutError, ValueError, KeyError):
            continue
        out.append(f"### {c.get('sel')} [{c.get('w')}x{c.get('h')} di y={c.get('y')}]")
        out.append(f"geser (drag) {2 * dx} px ke kiri dalam sekitar 0,3 dtk lalu lepas:")
        out += (["```"] + drag + ["```"]) if drag else ["tanpa gerak"]
        if s0 != s1:
            out.append(f"scrollLeft {s0} -> {s1}")
        out.append(f"roda mouse horizontal (deltaX {dx * 2}):")
        out += (["```"] + wheel + ["```"]) if wheel else ["tanpa gerak"]
        if s1 != s2:
            out.append(f"scrollLeft {s1} -> {s2}")
    if not out:
        return []
    head = ["", "## Geser dan roda 1366x768 (item yang bisa digeser: mouse ditekan, digeser, dilepas, lalu roda horizontal; cuplikan tiap 100 ms, format sama dengan Gerak terukur)"]
    return head + out + [""]


def _motion_ease(raw_rows: list) -> str:
    """Rough duration and progress at 25/50/75 percent of the biggest smooth change in raw 100 ms samples; empty when unclear."""
    best = None
    for idx in (1, 2, 3, 4, 5):
        scale = 100 if idx == 5 else 1
        vs = [r[idx] * scale for r in raw_rows]
        rng = max(vs) - min(vs)
        if rng >= (30 if idx == 5 else 8) and (best is None or rng > best[0]):
            best = (rng, vs)
    if best is None:
        return ""
    vs = best[1]
    first = next((k for k, v in enumerate(vs) if v != vs[0]), None)
    last = next((k for k in range(len(vs) - 1, -1, -1) if vs[k] != vs[-1]), None)
    if first is None or last is None:
        return ""
    lo, hi = max(first - 1, 0), min(last + 1, len(vs) - 1)
    ts = [r[0] for r in raw_rows[lo:hi + 1]]
    seg = vs[lo:hi + 1]
    if len(seg) < 4 or seg[0] == seg[-1]:
        return ""
    p = [(v - seg[0]) / (seg[-1] - seg[0]) for v in seg]
    if min(p) < -0.05 or max(p) > 1.05 or any(b < a - 0.03 for a, b in zip(p, p[1:])):
        return ""
    dur = ts[-1] - ts[0]
    if dur < 150:
        return ""

    def at(f: float) -> float:
        t = ts[0] + dur * f
        for k in range(1, len(ts)):
            if ts[k] >= t:
                return p[k - 1] + (p[k] - p[k - 1]) * (t - ts[k - 1]) / ((ts[k] - ts[k - 1]) or 1)
        return p[-1]

    a, m, b = at(0.25), at(0.5), at(0.75)
    label = ""
    if abs(a - 0.25) < 0.08 and abs(b - 0.75) < 0.08:
        label = ", linear"
    elif a >= 0.4:
        label = ", ease-out"
    elif b <= 0.6:
        label = ", ease-in"
    return f" [sekitar {dur} ms, kemajuan 25/50/75%: {a:.2f}/{m:.2f}/{b:.2f}{label}]"


def _motion_lines(raw, limit: int = 18, samples: int = 8) -> list[str]:
    """Moving elements as short time series (t ms, x,y WxH, opacity, transform); identical paths share one row, elements that only differ in fixed y and size follow the first one with the same x path."""
    try:
        items = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    groups: dict[str, dict] = {}
    by_x: dict[str, str] = {}
    for it in items:
        raw_rows = it.get("r", [])
        rows: list = []
        for r in raw_rows:
            if not rows or r[1:] != rows[-1][1:]:
                rows.append(r)
        if len(rows) > samples:
            rows = [rows[round(k * (len(rows) - 1) / (samples - 1))] for k in range(samples)]
        parts: list[str] = []
        prev = None
        for t, x, y, w, h, o, tr in rows:
            size = "" if prev == (w, h) else f" {w}x{h}"
            prev = (w, h)
            parts.append(f"{t}: {x},{y}{size}" + (f" o{o:g}" if o != 1 else "") + (f" {tr}" if tr else ""))
        cells = " | ".join(parts)
        name = it.get("n", "?")
        g = groups.get(cells)
        if g is not None:
            g["names"][name] = g["names"].get(name, 0) + 1
            continue
        fixed = len({(r[2], r[3], r[4]) for r in rows}) == 1
        xkey = "|".join(f"{r[0]}:{r[1]}:{r[5]}:{r[6]}" for r in rows)
        if fixed and xkey in by_x:
            tag = f"{name} {rows[0][3]}x{rows[0][4]} y{rows[0][2]}"
            ex = groups[by_x[xkey]]["extra"]
            ex[tag] = ex.get(tag, 0) + 1
            continue
        groups[cells] = {"names": {name: 1}, "extra": {}, "ease": _motion_ease(raw_rows)}
        if fixed:
            by_x[xkey] = cells
    out: list[str] = []
    folded: dict[str, int] = {}
    for i, (cells, g) in enumerate(groups.items()):
        if i >= limit:
            for s, n in g["names"].items():
                folded[s] = folded.get(s, 0) + n
            continue
        label = "+".join(s if n == 1 else f"{s} x{n}" for s, n in g["names"].items())
        out.append(f"{label} | {cells}{g['ease']}")
        if g["extra"]:
            out.append("  ikut gerak x sama: " + "; ".join(t if n == 1 else f"{t} x{n}" for t, n in g["extra"].items()))
    out += [f"... +{n} {s} bergerak dengan lintasan lain (tidak ditulis)" for s, n in folded.items()]
    return out


def _text_lines(raw, limit: int = 8, samples: int = 10) -> list[str]:
    """Elements whose text changes over time, as short series (t ms: "text")."""
    try:
        items = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    out: list[str] = []
    extra = 0
    for it in items:
        rows = it.get("r", [])
        if len(rows) > samples:
            rows = [rows[round(k * (len(rows) - 1) / (samples - 1))] for k in range(samples)]
        line = f"{it.get('n', '?')} | " + " | ".join(f'{t}: "{s[:40]}"' for t, s in rows)
        if line in out:
            continue
        if len(out) < limit:
            out.append(line)
        else:
            extra += 1
    if extra:
        out.append(f"... +{extra} teks lain berubah")
    return out


def _text_seen(cdp) -> str:
    try:
        v = str(cdp.js("(window.__rvTextData ? window.__rvTextData.size : -1) + '/' + (window.__rvMutN || 0)"))
    except Exception:
        return "?"
    return v if "/" in v and v.replace("/", "").lstrip("-").isdigit() else "?"


def _stage_ys(cdp, ys: list[int], v: int, max_y: int, extra: int = 6) -> list[int]:
    """Add scroll positions that show a demo stage fully when no regular position does."""
    try:
        boxes = json.loads(cdp.js("JSON.stringify(Array.from(document.querySelectorAll('[class*=stage]')).map(function (e) { var r = e.getBoundingClientRect(); return [Math.round(r.top + scrollY), Math.round(r.height)]; }).filter(function (b) { return b[1] >= 150 && b[1] <= 900; }))"))
    except Exception:
        return ys
    out = list(ys)
    added = 0
    for top, h in sorted(boxes):
        if added >= extra or h > v:
            continue
        if any(y <= top and top + h <= y + v for y in out):
            continue
        out.append(min(max(top + h // 2 - v // 2, 0), max_y))
        added += 1
    return sorted(set(out))


_MENU_LIST = r"""(() => {
  const all = Array.from(document.querySelectorAll('ul[class*=scramble] > *, ol[class*=scramble] > *')).slice(0, 8);
  return JSON.stringify(all.map((e) => {
    const r = e.getBoundingClientRect();
    return {text: (e.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 40), y: Math.round(r.top + scrollY), x: Math.round(r.left + r.width / 2), w: Math.round(r.width), h: Math.round(r.height)};
  }));
})()"""


def _menu_hover(cdp, v: int, max_y: int) -> list[str]:
    try:
        items = json.loads(cdp.js(_MENU_LIST) or "[]")
    except (TypeError, ValueError, RuntimeError):
        return []
    out: list[str] = []
    for it in items:
        try:
            top = min(max(int(it["y"]) + int(it["h"]) // 2 - v // 2, 0), max_y)
            cdp.js("window.scrollTo({top: " + str(top) + ", behavior: 'instant'})")
            cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=1, y=1)
            time.sleep(0.9)
            sy = int(float(cdp.js("Math.round(scrollY)")))
            cy = int(it["y"]) + int(it["h"]) // 2 - sy
            cdp.js("window.__rvMotionStart(1900, 100)")
            cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=int(it["x"]), y=cy)
            time.sleep(2.1)
            mo_in = _motion_lines(cdp.js("window.__rvMotionEnd()"))
            tx_in = _text_lines(cdp.js("window.__rvTextEnd()"))
            cdp.js("window.__rvMotionStart(1500, 100)")
            cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=1, y=1)
            time.sleep(1.7)
            mo_out = _motion_lines(cdp.js("window.__rvMotionEnd()"))
            tx_out = _text_lines(cdp.js("window.__rvTextEnd()"))
        except (RuntimeError, TimeoutError, ValueError, KeyError, TypeError):
            continue
        out.append(f'### hover item "{it.get("text")}" ({it.get("w")}x{it.get("h")} di y={it.get("y")})')
        changed = False
        for label, mo, tx in (("kursor masuk", mo_in, tx_in), ("kursor keluar", mo_out, tx_out)):
            if mo:
                out += [f"gerak saat {label}:", "```"] + mo + ["```"]
            if tx:
                out += [f"teks berubah saat {label}:", "```"] + tx + ["```"]
            changed = changed or bool(mo or tx)
        if not changed:
            out.append("tanpa gerak dan tanpa perubahan teks")
    if not out:
        return []
    return ["", "## Hover item menu (daftar ul/ol ber-class scramble; kursor masuk 1,9 dtk lalu keluar 1,5 dtk)"] + out + [""]


def _load_page(cdp, landed: str, settle: float) -> None:
    cdp.events[:] = [e for e in cdp.events if e != "Page.loadEventFired"]
    nav = cdp.call("Page.navigate", url=landed)
    if nav.get("errorText"):
        raise ValueError(nav["errorText"])
    cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
    time.sleep(settle + 1.0)
    cdp.js(DEFS)
    cdp.js(_MOUNT)
    cdp.js(_MOTION)
    cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=1, y=1)


def _in_window(raw, y0: int, y1: int) -> str:
    """Keep only moving elements whose document position overlaps the window [y0, y1)."""
    try:
        items = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return "[]"
    if not isinstance(items, list):
        return "[]"
    keep = [it for it in items if isinstance(it, dict) and (it.get("pin") or any(r[2] < y1 and r[2] + r[4] > y0 for r in it.get("r", [])))]
    return json.dumps(keep)


def _scroll_log(raw, samples: int = 8) -> str:
    try:
        rows = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return ""
    if not isinstance(rows, list) or len(rows) < 2:
        return ""
    if len(rows) > samples:
        rows = [rows[round(k * (len(rows) - 1) / (samples - 1))] for k in range(samples)]
    return " | ".join(f"{r[0]}: {r[1]}" for r in rows)


def _screen_target(cdp, screen: str, max_y: int):
    s = screen.strip().lower()
    if s == "atas":
        return 0
    if s == "footer":
        return max_y
    if s.startswith("y:") and s[2:].strip().isdigit():
        return min(int(s[2:].strip()), max_y)
    if s.startswith("teks:") and screen.strip()[5:].strip():
        term = json.dumps(screen.strip()[5:].strip().lower())
        try:
            top = float(cdp.js("(() => { const t = " + term + "; const e = Array.from(document.body.querySelectorAll('*')).find((x) => !x.firstElementChild && (x.textContent || '').toLowerCase().includes(t)); return e ? Math.round(e.getBoundingClientRect().top + scrollY) : -1; })()"))
        except (RuntimeError, TimeoutError, ValueError, TypeError):
            return None
        return None if top < 0 else min(max(int(top) - 100, 0), max_y)
    return None


def _tree_window(text: str, y0: int, y1: int) -> str:
    out: list[str] = []
    for line in text.split("\n"):
        p = _tree_parts(line)
        if p is None:
            out.append(line)
            continue
        try:
            top = int(p[2].split(",")[1])
            h = int(p[3].split("x")[1])
        except (ValueError, IndexError):
            out.append(line)
            continue
        if top < y1 and top + h > y0:
            out.append(line)
    return "\n".join(out)


def _screen_scan(cdp, landed: str, settle: float, y: int) -> list[str]:
    cdp.events[:] = [e for e in cdp.events if e != "Page.loadEventFired"]
    nav = cdp.call("Page.navigate", url=landed)
    if nav.get("errorText"):
        raise ValueError(nav["errorText"])
    cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
    time.sleep(settle + 1.0)
    cdp.js(DEFS)
    cdp.js(_MOUNT)
    cdp.js(_MOTION)
    meta = json.loads(cdp.js("JSON.stringify({v: innerHeight, w: innerWidth})"))
    v, w = max(int(meta["v"]), 1), max(int(meta["w"]), 1)
    cdp.js("window.scrollTo({top: " + str(max(y - v, 0)) + ", behavior: 'instant'})")
    cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=1, y=1)
    time.sleep(1.0)
    cdp.js("(window.scrollTo({top: " + str(y) + ", behavior: 'instant'}), window.__rvMotionStart(2600, 100))")
    time.sleep(3.0)
    idle = _motion_lines(cdp.js("window.__rvMotionEnd()"))
    idle_txt = _text_lines(cdp.js("window.__rvTextEnd()"))
    slow: list[str] = []
    slow_txt: list[str] = []
    start = max(y - 2 * v, 0)
    slow_log = ""
    if y > start:
        _load_page(cdp, landed, settle)
        cdp.js("window.scrollTo({top: " + str(start) + ", behavior: 'instant'})")
        time.sleep(1.0)
        steps = math.ceil((y - start) / 24)
        cdp.js("(function () { window.__rvDocY = true; window.__rvScrollLog = []; window.__rvMotionStart(" + str(steps * 50 + 1000) + ", 100); var s = " + str(start) + ", id = setInterval(function () { s = Math.min(s + 24, " + str(y) + "); window.scrollTo({top: s, behavior: 'instant'}); if (s >= " + str(y) + ") clearInterval(id); }, 50); return 'ok'; })()")
        time.sleep(steps * 0.05 + 1.4)
        slow = _motion_lines(_in_window(cdp.js("window.__rvMotionEnd()"), y, y + v))
        slow_txt = _text_lines(cdp.js("window.__rvTextEnd()"))
        slow_log = _scroll_log(cdp.js("JSON.stringify(window.__rvScrollLog || [])"))
        cdp.js("window.__rvDocY = false")
    up: list[str] = []
    up_txt: list[str] = []
    up_log = ""
    up_from = up_to = 0
    _load_page(cdp, landed, settle)
    try:
        max_y = int(float(cdp.js("Math.max(document.documentElement.scrollHeight - innerHeight, 0)")))
    except (TypeError, ValueError, RuntimeError):
        max_y = 0
    up_from = min(y + v, max_y)
    up_to = max(up_from - 3 * v, 0)
    if up_from > up_to:
        cdp.js("window.scrollTo({top: " + str(up_from) + ", behavior: 'instant'})")
        time.sleep(1.0)
        up_steps = math.ceil((up_from - up_to) / 24)
        cdp.js("(window.__rvDocY = true, window.__rvKeepPinned = true, window.__rvScrollLog = [], window.__rvMotionStart(" + str(up_steps * 90 + 1500) + ", 100))")
        for _ in range(up_steps):
            cdp.call("Input.dispatchMouseEvent", type="mouseWheel", x=w // 2, y=v // 2, deltaX=0, deltaY=-24)
            time.sleep(0.05)
        time.sleep(1.4)
        up = _motion_lines(_in_window(cdp.js("window.__rvMotionEnd()"), y - v // 2, y + v))
        up_txt = _text_lines(cdp.js("window.__rvTextEnd()"))
        up_log = _scroll_log(cdp.js("JSON.stringify(window.__rvScrollLog || [])"))
        cdp.js("window.__rvDocY = false; window.__rvKeepPinned = false")
    move: list[str] = []
    move_txt: list[str] = []
    for row, fy in enumerate((v // 2, v // 4, v * 3 // 4)):
        cdp.js("window.__rvMotionStart(1900, 100)")
        for k in range(2, 11):
            cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=w * k // 12, y=fy)
            time.sleep(0.15)
        time.sleep(0.5)
        lines = _motion_lines(cdp.js("window.__rvMotionEnd()"))
        if row == 0:
            move = lines
        move_txt += [ln for ln in _text_lines(cdp.js("window.__rvTextEnd()")) if ln not in move_txt]
    out = ["", f"## Layar tunggal y={y} (1366x768; mode layar tunggal: hanya layar ini yang diukur, pohon di atas dipotong ke baris yang menyentuh layar ini; mobile, mode gelap, dan klik tidak diukur)"]
    if idle:
        out += ["gerak sejak layar ini dicapai lewat lompatan gulir (animasi masuk atau reveal, lalu gerak sendiri; cuplikan tiap 100 ms selama 2,6 dtk):", "```"] + idle + ["```"]
    if idle_txt:
        out += ["teks yang berubah sendiri:", "```"] + idle_txt + ["```"]
    if slow:
        out += [f"gerak saat digulir pelan ke layar ini (halaman dimuat ulang; gulir 24 px per 50 ms dari y={start}; y di baris = posisi di dokumen, jadi elemen yang hanya ikut tergulir tidak ditulis; hanya elemen yang menyentuh layar ini):", "```"] + slow + ["```"]
        if slow_log:
            out.append("posisi gulir sebenarnya (waktu ms: scrollY): " + slow_log)
    if slow_txt:
        out += ["teks berubah saat digulir pelan:", "```"] + slow_txt + ["```"]
    if up:
        out += [f"gerak saat digulir NAIK dari y={up_from} ke y={up_to} (halaman dimuat ulang; gulir lewat roda mouse, 24 px per 50 ms; elemen yang menempel di layar ditulis dengan posisi di layar dan hanya yang terluar, lainnya y = posisi di dokumen; B = border-radius dari kiri-atas, kanan-atas, kanan-bawah, kiri-bawah, satu angka bila sama; C = clip-path):", "```"] + up + ["```"]
        if up_log:
            out.append("posisi gulir sebenarnya (waktu ms: scrollY): " + up_log)
    if up_txt:
        out += ["teks berubah saat digulir naik:", "```"] + up_txt + ["```"]
    if move:
        out += [f"kursor bergerak kiri ke kanan di y={v // 2}, x {w * 2 // 12} sampai {w * 10 // 12}, 150 ms per langkah:", "```"] + move + ["```"]
    if move_txt:
        out += [f"teks yang berubah saat kursor menyapu di y={v // 4}, {v // 2}, {v * 3 // 4}:", "```"] + move_txt[:8] + ["```"]
    if not (idle or idle_txt or move or move_txt or slow or slow_txt or up or up_txt):
        out.append("tanpa gerak dan tanpa perubahan teks")
    return out + [""]


def _motion_scan(cdp, landed: str, settle: float) -> list[str]:
    cdp.events[:] = [e for e in cdp.events if e != "Page.loadEventFired"]
    nav = cdp.call("Page.navigate", url=landed)
    if nav.get("errorText"):
        raise ValueError(nav["errorText"])
    cdp.wait("Page.loadEventFired", LOAD_TIMEOUT)
    time.sleep(settle + 1.0)
    cdp.js(DEFS)
    cdp.js(_MOUNT)
    cdp.js(_MOTION)
    meta = json.loads(cdp.js("JSON.stringify({h: Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0), v: innerHeight, w: innerWidth})"))
    v, w = max(int(meta["v"]), 1), max(int(meta["w"]), 1)
    max_y = max(int(meta["h"]) - v, 0)
    n = min(_MOTION_POS, math.ceil(max_y / v) + 1) if max_y else 1
    ys = [round(i * max_y / (n - 1)) for i in range(n)] if n > 1 else [0]
    ys = _stage_ys(cdp, ys, v, max_y)
    out: list[str] = []
    seen: list[str] = []
    for y in ys:
        cdp.js("window.scrollTo({top: " + str(y) + ", behavior: 'instant'})")
        cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=1, y=1)
        time.sleep(0.9)
        cdp.js("window.__rvMotionStart(1200, 100)")
        time.sleep(1.5)
        idle = _motion_lines(cdp.js("window.__rvMotionEnd()"))
        idle_txt = _text_lines(cdp.js("window.__rvTextEnd()"))
        seen.append(f"{y}={_text_seen(cdp)}")
        move: list[str] = []
        move_txt: list[str] = []
        for row, fy in enumerate((v // 2, v // 4, v * 3 // 4)):
            cdp.js("window.__rvMotionStart(1900, 100)")
            for k in range(2, 11):
                cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=w * k // 12, y=fy)
                time.sleep(0.15)
            time.sleep(0.5)
            lines = _motion_lines(cdp.js("window.__rvMotionEnd()"))
            if row == 0:
                move = lines
            move_txt += [ln for ln in _text_lines(cdp.js("window.__rvTextEnd()")) if ln not in move_txt]
        if idle or move or idle_txt or move_txt:
            out.append(f"### gulir y={y}")
        if idle:
            out += ["gerak sendiri setelah gulir (animasi masuk, autoplay, ticker):", "```"] + idle + ["```"]
        if idle_txt:
            out += ["teks yang berubah sendiri (ketikan, hitungan, acak huruf):", "```"] + idle_txt + ["```"]
        if move:
            out += [f"kursor bergerak kiri ke kanan di y={v // 2}, x {w * 2 // 12} sampai {w * 10 // 12}, 150 ms per langkah:", "```"] + move + ["```"]
        if move_txt:
            out += [f"teks yang berubah saat kursor menyapu di y={v // 4}, {v // 2}, {v * 3 // 4}:", "```"] + move_txt[:8] + ["```"]
    if any(not s.endswith("=?") for s in seen):
        out += ["pantau teks (posisi gulir=jumlah elemen bertulisan di layar): " + ", ".join(seen)]
    out += _menu_hover(cdp, v, max_y)
    if not out:
        return []
    head = ["", "## Gerak terukur 1366x768 (cuplikan tiap 100 ms: waktu ms: x,y LxT, o=opacity, T=translate, S=skala, R=rotasi perkiraan; hanya elemen di layar yang berubah)"]
    return head + out + [""]


def _repeated(tree: str) -> set[str]:
    """Selectors (with a class) that appear on two or more tree rows: list content such as cards, not one-off UI."""
    rows: dict[str, int] = {}
    for ln in tree.splitlines():
        s = ln.strip().split(" [", 1)[0]
        if "." in s:
            rows[s] = rows.get(s, 0) + 1
    return {s for s, n in rows.items() if n >= 2}


def _scroll_new(base: str, trees: list[str], limit: int = 400) -> list[str]:
    """Tree rows that only show up while scrolling (late-mounted content, JavaScript-driven motion); a selector with more than 3 variants is folded."""
    def key(ln: str) -> str:
        ln = re.sub(r"\s\"[^\"]*\"$", "", ln.rstrip())
        return re.sub(r"\[-?\d+,-?\d+ \d+x\d+\]|\[\d+x\d+\]", "[]", ln)

    seen = {key(ln) for ln in base.splitlines()}
    out: list[str] = []
    variants: dict[str, int] = {}
    for tree in trees:
        for ln in tree.splitlines():
            k = key(ln)
            if k in seen:
                continue
            seen.add(k)
            s = ln.strip().split(" [", 1)[0]
            variants[s] = variants.get(s, 0) + 1
            if variants[s] <= 3:
                out.append(ln)
    if len(out) > limit:
        out = out[:limit] + [f"... +{len(out) - limit} baris lainnya"]
    out += [f"... {s}: {n - 3} variasi lain selama gulir (gaya berubah terus, kemungkinan animasi JavaScript)" for s, n in variants.items() if n > 3]
    return out


def _dark_diff(light: str, dark: str, limit: int = 400, ignore: tuple = ()) -> list[str]:
    import re

    def key(ln: str) -> str:
        ln = re.sub(r"\s\"[^\"]*\"$", "", ln.rstrip())
        return re.sub(r"\[-?\d+,-?\d+ \d+x\d+\]|\[\d+x\d+\]", "[]", ln)

    seen = {key(ln) for ln in light.splitlines()}
    seen.update(key(ln) for ln in ignore)
    lines = [ln for ln in dark.splitlines() if key(ln) not in seen]
    if len(lines) > limit:
        lines = lines[:limit] + [f"... +{len(lines) - limit} baris berbeda lainnya"]
    return lines


def _ui_behavior(final, hovers) -> list[str]:
    def where(box):
        return f" [{box[0]},{box[1]} {box[2]}x{box[3]}]" if box and len(box) == 4 else ""

    names = {"o": "opacity", "t": "transform", "v": "visibility", "f": "filter", "p": "clip-path", "bgSize": "background-size", "bgPos": "background-position", "clipPath": "clip-path", "textDecoration": "text-decoration"}

    def delta(a, b):
        if isinstance(a, dict) and isinstance(b, dict):
            return "; ".join(f"{names.get(k, k)} {a.get(k)} -> {b.get(k)}" for k in b if a.get(k) != b.get(k)) or "berubah saat gulir lalu kembali ke nilai awal"
        return f"{a} -> {b}"

    def fold(lines):
        counts: dict[str, int] = {}
        for ln in lines:
            counts[ln] = counts.get(ln, 0) + 1
        return [ln + (f" (x{n})" if n > 1 else "") for ln, n in counts.items()]

    rev = []
    for r in (final or {}).get("reveals", []):
        kelas = ""
        if r.get("added") or r.get("removed"):
            kelas = " | kelas +" + ",".join(r.get("added") or []) + " -" + ",".join(r.get("removed") or [])
        back = "kembali saat digulir naik" if r.get("reverts") else "tetap"
        rev.append(f"- {r.get('el')}{where(r.get('box'))} | {r.get('kind')} | mulai langkah gulir {r.get('first')} | {delta(r.get('from'), r.get('to'))}{kelas} | {back}")
    hov = []
    for h in hovers or []:
        parts = [f"{names.get(k, k)} {v[0]} -> {v[1]}" for k, v in (h.get("changed") or {}).items()]
        for p, d in (h.get("pseudo") or {}).items():
            parts += [f"{p} {names.get(k, k)} {v[0]} -> {v[1]}" for k, v in d.items()]
        kid_lines = []
        for kd in h.get("kids") or []:
            kp = [f"{names.get(k, k)} {v[0]} -> {v[1]}" for k, v in (kd.get("changed") or {}).items()]
            for p, d in (kd.get("pseudo") or {}).items():
                kp += [f"{p} {names.get(k, k)} {v[0]} -> {v[1]}" for k, v in d.items()]
            if kp:
                kid_lines.append(f"  - anak {kd.get('sel')}{where(kd.get('box'))} | " + "; ".join(kp))
        if parts or kid_lines:
            hov.append(f"- {h.get('sel')}{where(h.get('box'))} | " + ("; ".join(parts) or "tanpa perubahan sendiri") + f" | transisi {h.get('transition', '')}")
            hov += kid_lines
    out: list[str] = []
    if rev:
        out += ["## Reveal terukur saat gulir (selector [x,y lebarxtinggi] | jenis | langkah gulir | dari -> ke)"] + fold(rev) + [""]
    if hov:
        out += ["## Hover terukur (kursor di atas elemen)"] + fold(hov) + [""]
    return out


def _ui_markdown(url: str, prep: dict, tree: str, mobile_tree: str = "", final=None, hovers=None, dark=None) -> str:
    out = [
        f"# UI {url}",
        "",
        "Pohon elemen atas ke bawah. Format: selector [x,y lebarxtinggi] properti yang bukan nilai bawaan. "
        "Nilai pohon diambil saat halaman baru dimuat (sebelum digulir): elemen dengan opacity/transform awal dan transisi adalah calon reveal. "
        "Bagian 'Reveal terukur saat gulir' dan 'Hover terukur' di bawah pohon memuat perubahan yang benar-benar diukur, dicocokkan lewat selector dan kotak [x,y lebarxtinggi].",
        "",
    ]
    vars_ = prep.get("vars") or {}
    if vars_:
        out += ["## Variabel CSS (:root)"] + [f"- {k}: {v}" for k, v in list(vars_.items())[:80]] + [""]
    kf = prep.get("keyframes") or []
    if kf:
        out += ["## @keyframes"] + [f"- {k.get('name')}: {k.get('frames')}" for k in kf] + [""]
    if tree:
        out += ["## Desktop 1366x768", "```", tree, "```", ""]
    if mobile_tree:
        out += ["## Mobile 390x844", "```", mobile_tree, "```", ""]
    if dark is not None:
        if dark:
            out += ["## Mode gelap 1366x768 (prefers-color-scheme: dark), hanya baris yang berbeda dari mode terang (posisi dan ukuran kotak diabaikan saat membandingkan)", "```"] + dark + ["```", ""]
        else:
            out += ["## Mode gelap", "Tidak ada perbedaan: tampilan tidak berubah lewat prefers-color-scheme (tema yang diatur tombol atau kelas tidak ikut terukur).", ""]
    out += _ui_behavior(final, hovers)
    return "\n".join(out)


def _write_crawl_md(folder: Path, pages, attr: str = "markdown", name: str = "crawl.md") -> Path | None:
    parts = [p for p in (getattr(r, attr, "") for r, _ in pages) if p]
    if not parts:
        return None
    path = folder / name
    path.write_text("\n\n<!-- ===== next page ===== -->\n\n".join(parts), encoding="utf-8")
    return path


def _landed(report: Report, requested: str, hash_routes: bool = False) -> str:
    m = re.search(r"\(dialihkan ke (.+)\)$", getattr(report, "source_url", "") or "")
    return _norm(m.group(1) if m else requested, hash_routes)


def crawl(
    url: str,
    max_pages: int = 1,
    allow_local: bool = False,
    progress=None,
    includes=(),
    excludes=(),
    max_depth=None,
    use_sitemap=False,
    allow_subdomains=False,
    allow_query=False,
    hash_routes=False,
    dedupe=False,
    max_path_depth=None,
    scope_path=False,
):
    """Read up to max_pages pages of one site (same host, robots.txt respected).
    includes/excludes: regex lists tested on the path of discovered links; max_depth: link hops from the start page.
    use_sitemap: also queue varied pages listed in the site's sitemap (they count as one hop from the start page).
    allow_subdomains: also follow subdomains of the start host; allow_query: follow URLs that have a query string;
    hash_routes: keep #/route and #!/route fragments as separate pages; dedupe: treat http/https, www, trailing slash and index.html as one page.
    max_path_depth: skip links with more than N path segments (absolute, Firecrawl DEPTH_LIMIT); scope_path: stay under the start URL's path (Firecrawl backward crawling off).
    The start URL is read even if robots.txt disallows it, because you gave it explicitly.
    Returns (pages, skipped, failed, index_path)."""
    from revengine.core.pipeline import save

    def norm(u: str) -> str:
        return _norm(u, hash_routes)

    def key(u: str) -> str:
        return _canon(u) if dedupe else u

    inc_re, exc_re = _compile(includes), _compile(excludes)
    scope = _scope(url) if scope_path else None

    def path_why(n: str) -> str:
        p = urllib.parse.urlsplit(n).path or "/"
        if max_path_depth is not None and _path_depth(p) > max_path_depth:
            return "pathdepth"
        if scope and not _in_scope(p, scope):
            return "scope"
        return _path_reject(n, inc_re, exc_re)
    limit = max(1, min(int(max_pages), MAX_PAGES))
    robots = _robots(url) if limit > 1 else None
    delay = _delay(robots)
    base = url
    extra, sitemap_count = [], None
    if use_sitemap and limit > 1:
        website.check_url(url, allow_local)
        raw = _sitemap_urls(url, robots)
        sitemap_count = len(raw)
        ok = [u for u in raw if not _reject(u, url, allow_query, allow_subdomains) and not path_why(norm(u))]
        extra = _diverse(ok, limit)
    queue, seen = [(url, 0)], {key(norm(url))}
    pages, skipped, failed = [], [], []
    rejected: dict[str, str] = {}
    done: set[str] = set()
    tries = 0
    while queue and len(pages) < limit and tries < limit * 2:
        cur, depth = queue.pop(0)
        if cur != url and robots is not None and not robots.can_fetch("*", cur):
            skipped.append(cur)
            continue
        if key(norm(cur)) in done:
            continue
        if tries and delay:
            time.sleep(delay)
        tries += 1
        if progress:
            progress(len(pages) + 1, limit, cur)
        try:
            report, shots, links = capture_full(cur, allow_local)
        except (ValueError, RuntimeError, TimeoutError) as exc:
            if cur == url:
                raise
            failed.append((cur, str(exc)))
            continue
        landed = _landed(report, cur, hash_routes)
        if _reject(landed, base, True, allow_subdomains) in ("external", "social"):
            if cur != url:
                rejected[cur] = "moved"
                continue
            base = landed
            scope = _scope(landed) if scope_path else None
            robots = _robots(landed) if limit > 1 else None
            delay = _delay(robots)
        if key(landed) in done:
            continue
        done.update({key(landed), key(norm(cur))})
        folder = save(report)
        write_shots(folder, shots)
        pages.append((report, folder))
        if extra:
            links = list(extra) + list(links)
            extra = []
        for link in links:
            why = _reject(link, base, allow_query, allow_subdomains)
            if why:
                rejected.setdefault(link, why)
                continue
            n = norm(link)
            if key(n) in seen:
                if urllib.parse.urlsplit(link).fragment and not urllib.parse.urlsplit(n).fragment:
                    rejected.setdefault(link, "section")
                continue
            why = "depth" if max_depth is not None and depth + 1 > max_depth else path_why(n)
            if why:
                rejected.setdefault(n, why)
                continue
            if robots is not None and not robots.can_fetch("*", n):
                rejected.setdefault(n, "robots")
                continue
            seen.add(key(n))
            queue.append((n, depth + 1))
    index = _write_index(url, pages, skipped, failed, rejected, sitemap_count) if limit > 1 else None
    if index:
        _write_crawl_md(index.parent, pages)
        _write_crawl_md(index.parent, pages, "ui_md", "crawl-ui.md")
    return pages, skipped, failed, index


def write_shots(folder: Path, shots: dict[str, bytes]) -> None:
    target = Path(folder) / "screens"
    target.mkdir(parents=True, exist_ok=True)
    for name, data in shots.items():
        (target / name).write_bytes(data)


def _short(text: str, n: int = 40) -> str:
    return text if len(text) <= n else text[: n - 3] + "..."


def _structure_section(st: dict) -> Section:
    secs, typ, comps = st.get("sections") or [], st.get("type") or [], st.get("comps") or []
    tok, txt = st.get("tokens") or {}, st.get("texts") or {}
    summary: list[str] = []
    if secs:
        summary += ["Susunan halaman (atas ke bawah):"] + [f"  {r}" for r in secs[:12]]
    if typ:
        summary += ["Tipografi per jenis elemen (font | ukuran | berat | tinggi baris | jarak huruf | warna | jumlah):"] + [f"  {r}" for r in typ[:16]]
    if comps:
        summary += ["Gaya komponen:"] + [f"  {r}" for r in comps[:10]]
    tab = st.get("tabfocus") or {}
    if tab:
        summary.append(f"Fokus lewat tombol Tab: {tab.get('n', 0)} elemen dilewati, {tab.get('fv', 0)} cocok :focus-visible")
        summary += [f"  {r}" for r in tab.get("rows") or []] or ["  tidak ada perubahan gaya fokus terlihat"]
    for key, label in (("radius", "Radius sudut"), ("shadow", "Bayangan"), ("gap", "Gap"), ("maxw", "Lebar maksimal"), ("grid", "Grid"), ("padding", "Padding")):
        if tok.get(key):
            summary.append(f"{label}: " + "; ".join(tok[key][:6]))
    if txt.get("headings"):
        summary.append("Heading: " + " | ".join(txt["headings"][:8]))
    if txt.get("buttons"):
        summary.append("Label tombol: " + " | ".join(txt["buttons"][:8]))
    detail = [f"Section | {r}" for r in secs] + [f"Tipografi | {r}" for r in typ] + [f"Komponen | {r}" for r in comps]
    detail += [f"Fokus Tab | {r}" for r in tab.get("rows") or []] + [f"Urutan Tab | {', '.join(tab.get('seq') or [])}"] * bool(tab)
    detail += [f"Token {k} | {'; '.join(v)}" for k, v in tok.items() if v]
    detail += [f"Heading | {h}" for h in txt.get("headings", [])] + [f"Tombol | {b}" for b in txt.get("buttons", [])]
    return Section(
        "Struktur UI", headline=f"{len(secs)} section, {len(typ)} gaya teks, {len(comps)} gaya komponen",
        summary=summary or ["Tidak ada struktur yang terbaca"], detail=detail,
        source="getComputedStyle dan getBoundingClientRect pada section halaman (pembungkus yang menutupi minimal 60% tinggi halaman ditelusuri ke dalam, header/footer di sampingnya ikut), elemen teks (h1-h6, p, a, button, li), komponen, dan maksimal 3000 elemen untuk token",
        limit="satu lebar layar 1366x768; teks yang disembunyikan sampai digulir tetap dihitung; kelas penanda komponen ditebak dari nama (btn, button, cta, card); gaya hover dan state lain selain fokus tidak ikut; fokus dipicu lewat focus() dari skrip (bukan keyboard), jadi gaya khusus :focus-visible bisa tidak muncul",
        finding="pengamatan",
    )


def _parse_row(row: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in row.split(" | ")]
    out: dict[str, str] = {}
    for p in parts[1:]:
        for key in ("tinggi", "display", "padding", "tata letak"):
            if p.startswith(key + " "):
                out[key] = p[len(key) + 1 :]
    return parts[0], out


def _rows_by_name(rows: list[str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for row in rows:
        name, fields = _parse_row(row)
        key, i = name, 2
        while key in out:
            key, i = f"{name} ({i})", i + 1
        out[key] = fields
    return out


def _type_sizes(rows: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for row in rows:
        p = [x.strip() for x in row.split(" | ")]
        if len(p) > 2 and p[2] not in out.setdefault(p[0], []):
            out[p[0]].append(p[2])
    return out


def _mobile_section(desk: dict, mob: dict) -> Section:
    ms, meta = mob.get("structure") or {}, mob.get("meta") or {}
    d, m = _rows_by_name(desk.get("sections") or []), _rows_by_name(ms.get("sections") or [])
    lines = [f"Layar mobile {meta.get('vw')}px, tinggi halaman {meta.get('h')}px (section desktop {len(d)}, mobile {len(m)})"]
    if meta.get("sw") and int(meta["sw"]) > int(meta.get("vw") or 0):
        lines.append(f"Ada geser horizontal: lebar isi {meta['sw']}px lebih besar dari layar {meta.get('vw')}px")
    diff: list[str] = []
    for name, df in d.items():
        mf = m.get(name)
        if mf is None:
            diff.append(f"{name} | hanya di desktop")
            continue
        ch = [f"{k} {df.get(k, '-')}→{mf.get(k, '-')}" for k in ("tinggi", "display", "padding", "tata letak") if df.get(k) != mf.get(k)]
        if ch:
            diff.append(f"{name} | " + " | ".join(ch))
    diff += [f"{name} | hanya di mobile" for name in m if name not in d]
    ds, mz = _type_sizes(desk.get("type") or []), _type_sizes(ms.get("type") or [])
    tdiff = [f"{t} {'/'.join(ds[t])}→{'/'.join(mz[t])}" for t in ds if t in mz and ds[t] != mz[t]]
    if diff:
        lines += ["Beda section (desktop→mobile):"] + [f"  {r}" for r in diff[:12]]
    if tdiff:
        lines.append("Ukuran teks yang berubah: " + "; ".join(tdiff))
    def _cs(rows: list[str]) -> set[str]:
        return {re.sub(r" \| x\d+.*$", "", r) for r in rows if not r.startswith("fokus")}

    dc, mc = _cs(desk.get("comps") or []), _cs(ms.get("comps") or [])
    cdiff = [f"hanya desktop: {r}" for r in sorted(dc - mc)[:6]] + [f"hanya mobile: {r}" for r in sorted(mc - dc)[:6]]
    if cdiff:
        lines += ["Gaya komponen yang berbeda:"] + [f"  {r}" for r in cdiff]
    td, tm = desk.get("tokens") or {}, ms.get("tokens") or {}
    for key, label in (("grid", "Grid"), ("gap", "Gap"), ("maxw", "Lebar maksimal")):
        dv, mv = td.get(key) or [], tm.get(key) or []
        if dv != mv:
            lines.append(f"{label} desktop: {'; '.join(dv[:4]) or '-'} → mobile: {'; '.join(mv[:4]) or '-'}")
    detail = diff + tdiff + cdiff + [f"Mobile section | {r}" for r in ms.get("sections") or []]
    detail += [f"Mobile tipografi | {r}" for r in ms.get("type") or []] + [f"Mobile komponen | {r}" for r in ms.get("comps") or []]
    return Section(
        "Tampilan mobile", headline=f"{len(diff)} section berbeda, {len(tdiff)} ukuran teks berubah", summary=lines, detail=detail,
        source="halaman dimuat ulang pada lebar 390x844 (Emulation.setDeviceMetricsOverride mobile=True), lalu Struktur UI dibaca lagi dan dibandingkan dengan desktop",
        limit="satu ukuran mobile; User-Agent tidak diganti, jadi situs yang membedakan HP lewat User-Agent bisa tampil seperti desktop; menu yang butuh klik tidak dibuka; section dicocokkan lewat nama selector, jadi yang kelasnya berubah di mobile tercatat 'hanya di ...'",
        finding="pengamatan",
    )


def build_report(url: str, prep: dict, steps: list[dict], final: dict, shot_names=(), hovers=(), structure=None, mobile=None) -> Report:
    parts = urllib.parse.urlsplit(url)
    name = re.sub(r"[^A-Za-z0-9._-]", "_", (parts.hostname or "site") + parts.path.rstrip("/"))[:75] + "-ui"
    g = prep.get
    hook = g("hook") or {}
    waapi = hook.get("waapi") or []
    sections: list[Section] = []

    libs = sorted({m.group(1).lower() for u in (g("scripts") or []) for m in LIB_RE.finditer(u)})
    markers = {k: v for k, v in (g("markers") or {}).items() if v}
    raf = int(g("rafPerSec") or 0)
    lines = []
    if g("globals"):
        lines.append("Objek global pustaka (terlihat di halaman): " + ", ".join(g("globals")))
    if libs:
        lines.append("Nama pustaka di URL skrip (DUGAAN dari nama berkas): " + ", ".join(libs))
    if markers:
        lines.append("Penanda di HTML: " + ", ".join(f"{k} x{v}" for k, v in markers.items()))
        hints = sorted({HINTS[k] for k in markers if k in HINTS})
        if hints:
            lines.append("Dugaan teknik dari penanda HTML: " + ", ".join(hints))
    io_opts = hook.get("ioOpts") or []
    lines.append(f"IntersectionObserver dibuat {hook.get('io', 0)}x" + (f" (opsi: {'; '.join(io_opts[:3])})" if io_opts else ""))
    lines.append(f"Listener: scroll {hook.get('scroll', 0)}, wheel {hook.get('wheel', 0)}, mousemove {hook.get('mousemove', 0)}, pointermove {hook.get('pointermove', 0)}")
    lines.append(f"requestAnimationFrame ~{raf}/detik saat halaman diam" + (" (ada loop animasi terus-menerus)" if raf >= 20 else ""))
    rafs = [int(s["raf"]) for s in steps if "raf" in s]
    if len(rafs) > 1:
        lines.append(f"requestAnimationFrame selama digulir: {rafs[-1] - rafs[0]} panggilan dalam {len(rafs)} langkah")
    lines.append(f"Element.animate (Web Animations API) dipanggil {len(waapi)}x")
    sections.append(
        Section(
            "Pustaka dan teknik", headline=f"IO {hook.get('io', 0)}x, rAF {raf}/dtk, {len(g('globals') or [])} objek pustaka", summary=lines,
            detail=list(g("scripts") or []) + list(g("styles") or []),
            source="pengait yang dipasang sebelum skrip situs berjalan + pemeriksaan objek global dan HTML",
            limit="hanya yang terjadi di satu muatan halaman; nama pustaka dari URL hanyalah dugaan; kode yang di-bundle bisa menyembunyikan pustaka",
            finding="pengamatan",
        )
    )

    rules = g("rules") or {}
    kf = g("keyframes") or []
    css = [
        f"@keyframes: {len(kf)}" + (f" ({', '.join(k['name'] for k in kf[:15])})" if kf else ""),
        f"Aturan CSS: transition {rules.get('transition', 0)}, animation {rules.get('animation', 0)}, scroll/view timeline {rules.get('timeline', 0)}, "
        f"sticky {rules.get('sticky', 0)}, scroll-snap {rules.get('snap', 0)}, scroll-behavior smooth {rules.get('smooth', 0)}, "
        f"will-change {rules.get('willChange', 0)}, backdrop-filter {rules.get('backdrop', 0)}, clip-path {rules.get('clip', 0)}",
        f"Elemen dengan will-change: {g('willChange') or 0}; elemen dengan animation-timeline bukan auto: {g('timelineEls') or 0}",
    ]
    if g("transitions"):
        css += ["Transisi terpakai (properti | durasi | easing):"] + [f"  {t}" for t in g("transitions")[:10]]
    if g("animations"):
        css += ["Animasi CSS terpasang (nama | durasi | easing | ulang | tunda):"] + [f"  {a}" for a in g("animations")[:10]]
    if g("blockedSheets"):
        css.append(f"Stylesheet lintas-asal yang tidak bisa dibaca lewat CSSOM: {g('blockedSheets')}")
    if g("cssFromText"):
        css.append(f"Teks stylesheet dibaca lewat CDP: {g('cssFromText')} berkas (hitungan aturan dari teks = perkiraan)")
    sections.append(
        Section(
            "Animasi CSS", headline=f"{len(kf)} keyframes, {rules.get('transition', 0)} aturan transition", summary=css,
            detail=[f"@keyframes {k['name']}: {k['frames']}" for k in kf] + list(g("transitions") or []) + list(g("animations") or []),
            source="CSSOM (document.styleSheets) dan getComputedStyle atas maksimal 4000 elemen",
            limit="stylesheet lintas-asal tidak terbaca; animasi yang hanya muncul saat hover, klik, atau ukuran layar lain tidak terlihat",
            finding="pengamatan",
        )
    )

    run = []
    for a in g("running") or []:
        frames = " → ".join(", ".join(f"{k}:{v}" for k, v in f.items()) for f in a.get("keyframes", []))
        run.append(
            f"{a.get('kind')} {a.get('name') or '-'} → {a.get('target')} | {a.get('duration')}ms tunda {a.get('delay')} {a.get('easing')} "
            f"ulang {a.get('iterations')} {a.get('state')} | {frames}"
        )
    run += [f"Element.animate {w['el']} | {w['kf']} | {w['opt']}" for w in waapi]
    sections.append(
        Section(
            "Animasi berjalan", headline=f"{len(g('running') or [])} animasi aktif, {len(waapi)} panggilan Element.animate",
            summary=run[:20] + ([f"... (+{len(run) - 20} lagi, lihat detail)"] if len(run) > 20 else []) or ["Tidak ada animasi aktif saat dicuplik"],
            detail=run, source="document.getAnimations() sesudah halaman dimuat + pengait Element.animate",
            limit="hanya cuplikan satu saat setelah muat; animasi yang dipicu scroll atau interaksi ada di bagian Reveal saat scroll",
            finding="pengamatan",
        )
    )

    reveals = final.get("reveals") or []
    kinds: dict[str, int] = {}
    for r in reveals:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    rows = []
    for r in reveals:
        extra = (f" | kelas +{','.join(r['added'])}" if r.get("added") else "") + (f" -{','.join(r['removed'])}" if r.get("removed") else "")
        rows.append(
            f"{r['el']} | {r['kind']} | langkah {r['first']} | opacity {r['from']['o']}→{r['to']['o']} | "
            f"transform {_short(r['from']['t'])}→{_short(r['to']['t'])}{extra} | {'kembali saat digulir naik' if r.get('reverts') else 'tetap'}"
        )
    head = [
        f"Dipantau {final.get('tracked', 0)} elemen; {len(reveals)} berubah saat digulir (tinggi halaman {prep.get('scrollHeight')}px, {len(steps)} langkah)",
        "Jumlah animasi aktif tiap langkah scroll: " + ",".join(str(s.get("anims")) for s in steps),
    ]
    if final.get("detached"):
        head.append(f"{final['detached']} elemen dilepas dari halaman saat digulir (tidak dihitung sebagai reveal)")
    if kinds:
        head.append("Jenis: " + ", ".join(f"{k} x{v}" for k, v in kinds.items()))
    sections.append(
        Section(
            "Reveal saat scroll", headline=f"{len(reveals)} elemen berubah saat digulir", summary=head + rows[:25] + ([f"... (+{len(rows) - 25} lagi, lihat detail)"] if len(rows) > 25 else []),
            detail=rows, source="gulir bertahap (sekitar 0,7 tinggi layar per langkah, jeda 350 ms) sambil membandingkan opacity, transform, visibility, filter, clip-path, dan kelas",
            limit="jenis (reveal, parallax) disimpulkan dari pola perubahan; jeda 350 ms bisa melewatkan animasi cepat; lebar layar tetap 1366x768; tidak ada hover atau klik",
            finding="turunan",
        )
    )

    hrules = list(g("hoverRules") or [])
    if hovers or hrules:
        changed = [h for h in hovers if h.get("changed") or h.get("pseudo")]
        hrows = []
        for h in changed:
            parts = [f"{k} {_short(str(v[0]), 30)}→{_short(str(v[1]), 30)}" for k, v in (h.get("changed") or {}).items()]
            for pn, pc in (h.get("pseudo") or {}).items():
                parts.append(pn + " " + ", ".join(f"{k} {_short(str(v[0]), 30)}→{_short(str(v[1]), 30)}" for k, v in pc.items()))
            hrows.append(f"{h['sel']} | {'; '.join(parts)} | transisi: {_short(h.get('transition', '-'), 60)}")
        sections.append(
            Section(
                "Efek hover", headline=f"{len(changed)} dari {len(hovers)} elemen berubah saat hover",
                summary=[f"Diuji {len(hovers)} elemen; {len(changed)} berubah. Aturan :hover yang tertulis di CSS: {len(hrules)}"] + hrows[:15] + ([] if hrows else ["Tidak ada perubahan gaya terlihat pada elemen yang diuji"]) + [f"CSS :hover | {r}" for r in hrules[:15]],
                detail=hrows + [f"{h['sel']} | tanpa perubahan | transisi: {_short(h.get('transition', '-'), 60)}" for h in hovers if not (h.get("changed") or h.get("pseudo"))] + [f"CSS :hover | {r}" for r in hrules], source="kursor digerakkan ke tengah tiap elemen (tanpa klik), lalu gaya sebelum dan sesudah dibandingkan",
                limit="elemen uji dipilih dari yang terlihat di layar awal (maksimal 20, disebar per area layar); aturan :hover dibaca dengan regex dari teks CSS (perkiraan, hover yang diatur JavaScript tidak terbaca); ::before/::after milik elemen yang di-hover ikut diukur (hanya bila content bukan none); efek pada elemen anak diukur untuk maksimal 40 keturunan tiap elemen uji (tampil di ui.md)",
                finding="pengamatan",
            )
        )

    layout = g("layout") or {}
    design = [f"Judul: {g('title') or '(kosong)'}", f"Layar uji: {g('vw')}x{g('vh')}"]
    if g("fonts"):
        design.append("Font teratas: " + ", ".join(g("fonts")))
    if g("fontFaces"):
        design.append("@font-face: " + ", ".join(g("fontFaces")))
    if g("colors"):
        design.append("Warna teratas: " + "; ".join(g("colors")[:8]))
    design.append(f"Tata letak: flex {layout.get('flex', 0)}, grid {layout.get('grid', 0)}, fixed {layout.get('fixed', 0)}, sticky {layout.get('sticky', 0)}")
    if g("media"):
        design.append("Titik ubah (media): " + "; ".join(g("media")[:12]))
    var_lines = [f"{k}: {v}" for k, v in (g("vars") or {}).items()]
    if var_lines:
        design.append(f"Variabel CSS di :root ({len(var_lines)}): " + "; ".join(var_lines[:12]))
    sections.append(
        Section(
            "Desain", headline=f"{len(g('fonts') or [])} font, {len(var_lines)} variabel CSS", summary=design, detail=var_lines,
            source="getComputedStyle atas maksimal 4000 elemen + CSSOM", limit="satu lebar layar; warna dihitung dari gaya akhir, bukan dari sistem desain asli",
            finding="pengamatan",
        )
    )

    if structure:
        sections.append(_structure_section(structure))
        if mobile:
            sections.append(_mobile_section(structure, mobile))

    if shot_names:
        sections.append(
            Section(
                "Tangkapan layar", headline=f"{len(shot_names)} gambar di folder screens", summary=[f"screens\\{n}" for n in shot_names],
                source="Page.captureScreenshot pada posisi scroll atas, tengah, dan bawah", limit="hanya viewport (desktop 1366x768; mobile 390x844, nama berkas berawalan m), bukan seluruh halaman; animasi tidak tertangkap sebagai video",
                finding="pengamatan",
            )
        )

    blob = json.dumps({"prep": prep, "steps": steps, "final": final}, sort_keys=True).encode()
    report = Report(name, Kind.WEBSITE, len(blob), hashlib.sha256(blob).hexdigest(), sections)
    report.source_url = url
    return report