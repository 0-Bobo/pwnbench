'use strict';
const vm = require('vm');

const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const routes = input.routes || {};
const VOID = new Set(['input', 'br', 'img', 'meta', 'link', 'hr', 'path', 'circle', 'rect', 'stop', 'ellipse']);

function decode(s) {
  return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}

function encode(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function parseInto(parent, html) {
  const re = /<!--[\s\S]*?-->|<\/([\w-]+)\s*>|<([\w-]+)((?:\s+[^\s=<>\/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*(\/?)>|[^<]+|</g;
  let node = parent;
  let m;
  while ((m = re.exec(html))) {
    if (m[0].startsWith('<!--')) continue;
    if (m[1]) {
      let up = node;
      while (up !== parent && up.tagName !== m[1].toUpperCase()) up = up.parentNode;
      if (up !== parent) node = up.parentNode;
    } else if (m[2]) {
      const el = new Element(m[2]);
      const attrs = /([^\s=<>\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
      let a;
      while ((a = attrs.exec(m[3] || ''))) el.setAttribute(a[1], decode(a[2] ?? a[3] ?? a[4] ?? ''));
      node.appendChild(el);
      if (!m[4] && !VOID.has(m[2])) node = el;
    } else {
      node.childNodes.push({ text: decode(m[0]) });
    }
  }
}

function matchesSimple(el, sel) {
  const parts = sel.match(/:not\([^)]*\)|\[[^\]]*\]|[.#]?[\w-]+/g) || [];
  return parts.every((p) => {
    if (p.startsWith(':not(')) return !matchesSimple(el, p.slice(5, -1));
    if (p.startsWith('.')) return el.classList.contains(p.slice(1));
    if (p.startsWith('#')) return el.id === p.slice(1);
    if (p.startsWith('[')) {
      const [name, value] = p.slice(1, -1).split('=');
      if (value === undefined) return el.hasAttribute(name);
      return el.getAttribute(name) === value.replace(/^["']|["']$/g, '');
    }
    return el.tagName === p.toUpperCase();
  });
}

function matches(el, selector) {
  return selector.split(',').some((chain) => {
    const steps = [];
    let direct = '';
    for (const token of chain.match(/>|(?:\[[^\]]*\]|:not\([^)]*\)|[^\s>\[:])+/g) || []) {
      if (token === '>') direct = '>';
      else { steps.push(direct + token); direct = ''; }
    }
    const walk = (node, i, direct) => {
      if (i < 0) return true;
      let cur = node.parentNode;
      while (cur && cur.tagName) {
        if (matchesSimple(cur, steps[i].replace(/^>/, '')) && walk(cur, i - 1, steps[i].startsWith('>'))) return true;
        if (direct) return false;
        cur = cur.parentNode;
      }
      return false;
    };
    const last = steps.length - 1;
    return matchesSimple(el, steps[last].replace(/^>/, '')) && walk(el, last - 1, steps[last].startsWith('>'));
  });
}

class Element {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.attributes = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.listeners = {};
    this.style = {};
    this.files = [];
  }
  setAttribute(n, v) {
    this.attributes.set(n, String(v));
    if (n === 'style') {
      for (const rule of String(v).split(';')) {
        const [k, ...rest] = rule.split(':');
        if (rest.length) this.style[k.trim().replace(/-(\w)/g, (x, c) => c.toUpperCase())] = rest.join(':').trim();
      }
    }
  }
  getAttribute(n) { return this.attributes.has(n) ? this.attributes.get(n) : null; }
  hasAttribute(n) { return this.attributes.has(n); }
  removeAttribute(n) { this.attributes.delete(n); }
  get id() { return this.getAttribute('id') || ''; }
  set id(v) { this.setAttribute('id', v); }
  get title() { return this.getAttribute('title') || ''; }
  set title(v) { this.setAttribute('title', v); }
  get className() { return this.getAttribute('class') || ''; }
  set className(v) { this.setAttribute('class', v); }
  get classList() {
    const el = this;
    const list = () => el.className.split(/\s+/).filter(Boolean);
    const api = {
      contains: (c) => list().includes(c),
      add: (...c) => { el.className = [...new Set([...list(), ...c])].join(' '); },
      remove: (...c) => { el.className = list().filter((x) => !c.includes(x)).join(' '); },
      toggle: (c, force) => {
        const on = force === undefined ? !api.contains(c) : !!force;
        api[on ? 'add' : 'remove'](c);
        return on;
      },
    };
    return api;
  }
  get dataset() {
    const el = this;
    const attr = (k) => 'data-' + k.replace(/[A-Z]/g, (c) => '-' + c.toLowerCase());
    return new Proxy({}, {
      get: (t, k) => el.getAttribute(attr(k)) ?? undefined,
      set: (t, k, v) => { el.setAttribute(attr(k), v); return true; },
    });
  }
  get value() { return this._value ?? this.getAttribute('value') ?? ''; }
  set value(v) { this._value = String(v); }
  get disabled() { return this.hasAttribute('disabled'); }
  set disabled(v) { if (v) this.setAttribute('disabled', ''); else this.removeAttribute('disabled'); }
  get children() { return this.childNodes.filter((c) => c instanceof Element); }
  get nextElementSibling() {
    const s = this.parentNode.children;
    return s[s.indexOf(this) + 1] || null;
  }
  appendChild(c) { c.parentNode = this; this.childNodes.push(c); return c; }
  get firstChild() { return this.childNodes[0] || null; }
  removeChild(c) {
    const i = this.childNodes.indexOf(c);
    if (i >= 0) this.childNodes.splice(i, 1);
    c.parentNode = null;
    return c;
  }
  get textContent() { return this.childNodes.map((c) => (c instanceof Element ? c.textContent : c.text)).join(''); }
  set textContent(v) { this.childNodes = [{ text: String(v) }]; this._html = encode(v); }
  get innerHTML() { return this._html ?? ''; }
  set innerHTML(v) { this.childNodes = []; this._html = String(v); parseInto(this, String(v)); }
  all() { return this.children.flatMap((c) => [c, ...c.all()]); }
  matches(s) { return matches(this, s); }
  closest(s) {
    let cur = this;
    while (cur && cur.tagName) {
      if (matches(cur, s)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  querySelectorAll(s) { return this.all().filter((e) => matches(e, s)); }
  querySelector(s) { return this.querySelectorAll(s)[0] || null; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn); }
  dispatch(type, props) {
    const event = { type, target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {}, ...props };
    let cur = this;
    while (cur) {
      event.currentTarget = cur;
      const inline = cur.getAttribute && cur.getAttribute('on' + type);
      if (inline) vm.runInContext('(function(event){' + inline + '\n})', context).call(cur, event);
      for (const fn of (cur.listeners[type] || [])) fn.call(cur, event);
      cur = cur.parentNode || (cur === document.documentElement ? document : null);
    }
    return event;
  }
  click() { if (!this.disabled) this.dispatch('click'); }
  focus() { document.activeElement = this; }
  select() {}
  scrollIntoView() {}
}

const root = new Element('html');
parseInto(root, input.html.replace(/<(script|style)\b[\s\S]*?<\/\1>/g, ''));
const body = root.querySelector('body') || root;
const document = {
  documentElement: root,
  body,
  activeElement: body,
  listeners: {},
  getElementById: (id) => root.all().find((e) => e.id === id) || null,
  querySelector: (s) => root.querySelector(s),
  querySelectorAll: (s) => root.querySelectorAll(s),
  createElement: (t) => new Element(t),
  addEventListener: Element.prototype.addEventListener,
  removeEventListener: Element.prototype.removeEventListener,
};

function storage(initial) {
  const data = new Map(Object.entries(initial || {}));
  return {
    getItem: (k) => (data.has(k) ? data.get(k) : null),
    setItem: (k, v) => data.set(k, String(v)),
    removeItem: (k) => data.delete(k),
  };
}

const calls = [];
const bodies = [];
const streams = [];
const windowListeners = {};

async function fetchStub(url, opts) {
  calls.push(((opts && opts.method) || 'GET') + ' ' + url);
  bodies.push((opts && opts.body) || null);
  const route = routes[url] || routes[url.split('?')[0]] || { status: 400, body: { detail: 'No binary loaded' } };
  const status = route.status || 200;
  return { ok: status < 400, status, statusText: 'status ' + status, json: async () => JSON.parse(JSON.stringify(route.body ?? {})) };
}

const context = vm.createContext({
  document,
  console,
  fetch: fetchStub,
  calls,
  bodies,
  routes,
  streams,
  localStorage: storage(input.storage),
  sessionStorage: storage(input.session),
  location: { hash: input.hash || '' },
  history: { pushState: (a, b, url) => { context.location.hash = url; } },
  innerWidth: input.width || 1440,
  navigator: { clipboard: { writeText: async (t) => { context.copied = t; } } },
  EventSource: class { constructor(url) { this.url = url; streams.push(this); } close() { this.closed = true; } },
  FormData: class { constructor() { this.fields = []; } append(k, v) { this.fields.push([k, v]); } },
  URLSearchParams,
  btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  TextEncoder,
  setTimeout: () => 0,
  clearTimeout: () => {},
  requestAnimationFrame: () => 0,
  cancelAnimationFrame: () => {},
  performance: { now: () => 0 },
  prompt: () => null,
  addEventListener: (type, fn) => { (windowListeners[type] ||= []).push(fn); },
  getComputedStyle: () => ({ getPropertyValue: () => '' }),
});
context.window = context;

const settle = async () => { for (let i = 0; i < 25; i++) await new Promise((r) => setImmediate(r)); };
context.settle = settle;

(async () => {
  try {
    const script = input.html.match(/<script>([\s\S]*?)<\/script>/)[1];
    vm.runInContext(script, context);
    const moduleScript = input.html.match(/<script type="module">([\s\S]*?)<\/script>/);
    if (moduleScript) vm.runInContext(moduleScript[1].replace(/export\s*\{[^}]*\};/, ''), context);
    await settle();
    const result = await vm.runInContext('(async () => {' + (input.scenario || '') + '\n})()', context);
    process.stdout.write(JSON.stringify({ result: result === undefined ? null : result }));
  } catch (e) {
    process.stdout.write(JSON.stringify({ error: String((e && e.name) || '') + ': ' + String((e && e.message) || e) }));
  }
})();
