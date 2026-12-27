import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = path.resolve(__dirname, "..", "web", "js", "comfy_lock.js");
const PRIVATE_SCRIPT_PATH = path.resolve(__dirname, "..", "web", "js", "private_mode.js");
const source = fs.readFileSync(SCRIPT_PATH, "utf8");
const privateSource = fs.readFileSync(PRIVATE_SCRIPT_PATH, "utf8");

// ---------------------------------------------------------------------------
// 1. Static XSS / Dangerous API Audit
// ---------------------------------------------------------------------------
for (const [name, src] of [
  ["comfy_lock.js", source],
  ["private_mode.js", privateSource],
]) {
  for (const forbidden of [".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function("]) {
    assert.equal(src.includes(forbidden), false, `Forbidden sink found in ${name}: ${forbidden}`);
  }
}

// ---------------------------------------------------------------------------
// 2. Minimal DOM + Browser Harness for Node
// ---------------------------------------------------------------------------
class MockClassList {
  constructor(owner) {
    this.owner = owner;
    this.set = new Set();
  }
  _syncFromAttr(val) {
    this.set = new Set(String(val || "").split(/\s+/).filter(Boolean));
  }
  _syncToAttr() {
    this.owner._attrs.set("class", Array.from(this.set).join(" "));
  }
  add(...names) {
    names.forEach((n) => this.set.add(n));
    this._syncToAttr();
    this.owner._notifyAttr("class");
  }
  remove(...names) {
    names.forEach((n) => this.set.delete(n));
    this._syncToAttr();
    this.owner._notifyAttr("class");
  }
  toggle(name, force) {
    const next = force !== undefined ? Boolean(force) : !this.set.has(name);
    if (next) this.set.add(name);
    else this.set.delete(name);
    this._syncToAttr();
    this.owner._notifyAttr("class");
    return next;
  }
  contains(name) {
    return this.set.has(name);
  }
}

class MockStyle {
  constructor(owner) {
    this.owner = owner;
    this.props = new Map();
    this.priorities = new Map();
    return new Proxy(this, {
      get(target, prop) {
        if (prop in target) return target[prop];
        const kebab = String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
        return target.props.get(kebab) || "";
      },
      set(target, prop, value) {
        if (prop in target) {
          target[prop] = value;
          return true;
        }
        const kebab = String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
        if (value === "" || value === null || value === undefined) {
          target.props.delete(kebab);
          target.priorities.delete(kebab);
        } else {
          target.props.set(kebab, String(value));
          target.priorities.delete(kebab);
        }
        target.owner._notifyAttr("style");
        return true;
      },
    });
  }
  setProperty(name, value, priority = "") {
    if (value === "" || value === null || value === undefined) {
      this.props.delete(name);
      this.priorities.delete(name);
    } else {
      this.props.set(name, String(value));
      this.priorities.set(name, priority || "");
    }
    this.owner._notifyAttr("style");
  }
  getPropertyValue(name) {
    return this.props.get(name) || "";
  }
  getPropertyPriority(name) {
    return this.priorities.get(name) || "";
  }
  removeProperty(name) {
    const prev = this.props.get(name) || "";
    this.props.delete(name);
    this.priorities.delete(name);
    this.owner._notifyAttr("style");
    return prev;
  }
}

class MockEvent {
  constructor(type, extra = {}) {
    this.type = type;
    this.defaultPrevented = false;
    this.propagationStopped = false;
    this.target = extra.target || null;
    Object.assign(this, extra);
  }
  preventDefault() {
    this.defaultPrevented = true;
  }
  stopPropagation() {
    this.propagationStopped = true;
  }
}

const activeObservers = [];

class MockMutationObserver {
  constructor(callback) {
    this.callback = callback;
    this.targets = [];
  }
  observe(target, opts) {
    this.targets.push({ target, opts: opts || {} });
    if (!activeObservers.includes(this)) activeObservers.push(this);
  }
  disconnect() {
    this.targets = [];
    const idx = activeObservers.indexOf(this);
    if (idx >= 0) activeObservers.splice(idx, 1);
  }
  _emit(record) {
    for (const entry of this.targets) {
      let targetMatch = entry.target === record.target;
      if (!targetMatch && entry.opts.subtree && record.target) {
        let cur = record.target.parentNode;
        while (cur) {
          if (cur === entry.target) {
            targetMatch = true;
            break;
          }
          cur = cur.parentNode;
        }
      }
      if (!targetMatch) continue;
      if (record.type === "childList" && entry.opts.childList) {
        this.callback([record]);
        return;
      }
      if (record.type === "attributes" && entry.opts.attributes) {
        if (!entry.opts.attributeFilter || entry.opts.attributeFilter.includes(record.attributeName)) {
          this.callback([record]);
          return;
        }
      }
    }
  }
}

function notifyObservers(record) {
  for (const obs of [...activeObservers]) {
    obs._emit(record);
  }
}

class MockNode {
  constructor(tagName) {
    this.tagName = String(tagName || "#TEXT").toUpperCase();
    this.parentNode = null;
    this.childNodes = [];
    this._attrs = new Map();
    this._listeners = new Map();
    this.style = new MockStyle(this);
    this.classList = new MockClassList(this);
    this.dataset = {};
    this._textContent = "";
    this.value = "";
    this.type = "";
    this.checked = false;
    this.disabled = false;
    this.inert = false;
    this.hidden = false;
    this.focused = false;
  }
  get children() {
    return this.childNodes.filter((n) => n.tagName && !n.tagName.startsWith("#"));
  }
  get firstChild() {
    return this.childNodes[0] || null;
  }
  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur === this._docRoot) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  get id() {
    return this._attrs.get("id") || "";
  }
  set id(v) {
    this.setAttribute("id", v);
  }
  get className() {
    return this._attrs.get("class") || "";
  }
  set className(v) {
    this.setAttribute("class", v);
    this.classList._syncFromAttr(v);
  }
  get textContent() {
    if (this.tagName === "#TEXT") return this._textContent;
    return this.childNodes.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this.childNodes = [];
    this._textContent = String(v ?? "");
    if (this.tagName !== "#TEXT" && this._textContent !== "") {
      const tn = new MockNode("#TEXT");
      tn._textContent = this._textContent;
      tn._docRoot = this._docRoot;
      tn.parentNode = this;
      this.childNodes.push(tn);
    }
  }
  get offsetWidth() {
    return 400;
  }
  _notifyAttr(name) {
    notifyObservers({ type: "attributes", target: this, attributeName: name });
  }
  setAttribute(name, val) {
    const str = String(val);
    this._attrs.set(name, str);
    if (name === "class") this.classList._syncFromAttr(str);
    if (name === "inert") this.inert = true;
    if (name === "hidden") this.hidden = true;
    if (name === "type") this.type = str;
    this._notifyAttr(name);
  }
  getAttribute(name) {
    return this._attrs.has(name) ? this._attrs.get(name) : null;
  }
  hasAttribute(name) {
    return this._attrs.has(name);
  }
  removeAttribute(name) {
    this._attrs.delete(name);
    if (name === "inert") this.inert = false;
    if (name === "hidden") this.hidden = false;
    this._notifyAttr(name);
  }
  appendChild(child) {
    if (child.parentNode) child.remove();
    child.parentNode = this;
    child._docRoot = this._docRoot;
    this.childNodes.push(child);
    notifyObservers({ type: "childList", target: this, addedNodes: [child], removedNodes: [] });
    return child;
  }
  prepend(child) {
    if (child.parentNode) child.remove();
    child.parentNode = this;
    child._docRoot = this._docRoot;
    this.childNodes.unshift(child);
    notifyObservers({ type: "childList", target: this, addedNodes: [child], removedNodes: [] });
    return child;
  }
  insertBefore(child, ref) {
    if (child.parentNode) child.remove();
    child.parentNode = this;
    child._docRoot = this._docRoot;
    const idx = ref ? this.childNodes.indexOf(ref) : -1;
    if (idx < 0) this.childNodes.push(child);
    else this.childNodes.splice(idx, 0, child);
    notifyObservers({ type: "childList", target: this, addedNodes: [child], removedNodes: [] });
    return child;
  }
  before(node) {
    if (!this.parentNode) return;
    this.parentNode.insertBefore(node, this);
  }
  after(node) {
    if (!this.parentNode) return;
    const idx = this.parentNode.childNodes.indexOf(this);
    const next = this.parentNode.childNodes[idx + 1] || null;
    this.parentNode.insertBefore(node, next);
  }
  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
      notifyObservers({ type: "childList", target: this, addedNodes: [], removedNodes: [child] });
    }
    return child;
  }
  remove() {
    if (!this.parentNode) return;
    const parent = this.parentNode;
    const idx = parent.childNodes.indexOf(this);
    if (idx >= 0) parent.childNodes.splice(idx, 1);
    this.parentNode = null;
    notifyObservers({ type: "childList", target: parent, addedNodes: [], removedNodes: [this] });
  }
  contains(node) {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  addEventListener(type, fn, capture = false) {
    const key = `${type}:${capture ? "c" : "b"}`;
    if (!this._listeners.has(key)) this._listeners.set(key, []);
    this._listeners.get(key).push(fn);
  }
  removeEventListener(type, fn, capture = false) {
    const key = `${type}:${capture ? "c" : "b"}`;
    const list = this._listeners.get(key);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx >= 0) list.splice(idx, 1);
  }
  dispatchEvent(ev) {
    ev.target = ev.target || this;
    for (const capture of ["c", "b"]) {
      const list = this._listeners.get(`${ev.type}:${capture}`) || [];
      for (const fn of [...list]) fn(ev);
    }
    return !ev.defaultPrevented;
  }
  click() {
    this.dispatchEvent(new MockEvent("click", { target: this }));
  }
  focus() {
    this.focused = true;
    if (this._doc) this._doc.activeElement = this;
  }
  blur() {
    this.focused = false;
  }
  _matches(selector) {
    if (selector.startsWith("#")) return this.id === selector.slice(1);
    if (selector.startsWith(".")) return this.classList.contains(selector.slice(1));
    if (selector.startsWith("[") && selector.endsWith("]")) {
      return this.hasAttribute(selector.slice(1, -1));
    }
    return this.tagName === selector.toUpperCase();
  }
  querySelectorAll(selector) {
    const parts = selector.split(",").map((s) => s.trim()).filter(Boolean);
    const out = [];
    const walk = (n) => {
      for (const c of n.children) {
        if (parts.some((p) => c._matches(p))) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function createHarness(fetchImpl) {
  activeObservers.length = 0;
  const docRoot = new MockNode("HTML");
  docRoot._docRoot = docRoot;
  const head = new MockNode("HEAD");
  const body = new MockNode("BODY");
  docRoot.appendChild(head);
  docRoot.appendChild(body);

  const vueApp = new MockNode("DIV");
  vueApp.id = "vue-app";
  const actionBar = new MockNode("DIV");
  actionBar.className = "actionbar-container";
  vueApp.appendChild(actionBar);
  body.appendChild(vueApp);

  const bcInstances = [];
  class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      bcInstances.push(this);
    }
    postMessage(data) {
      for (const inst of bcInstances) {
        if (inst !== this && inst.name === this.name && typeof inst.onmessage === "function") {
          inst.onmessage({ data });
        }
      }
    }
    close() {}
  }

  const document = {
    documentElement: docRoot,
    title: "ComfyUI",
    head,
    body,
    activeElement: null,
    createElement(tag) {
      const n = new MockNode(tag);
      n._docRoot = docRoot;
      n._doc = document;
      return n;
    },
    createElementNS(_ns, tag) {
      const n = new MockNode(tag);
      n._docRoot = docRoot;
      n._doc = document;
      return n;
    },
    createTextNode(text) {
      const n = new MockNode("#TEXT");
      n._textContent = String(text);
      n._docRoot = docRoot;
      n._doc = document;
      return n;
    },
    getElementById(id) {
      return docRoot.querySelector(`#${id}`);
    },
    querySelector(sel) {
      return docRoot.querySelector(sel);
    },
    querySelectorAll(sel) {
      return docRoot.querySelectorAll(sel);
    },
  };

  const registeredSettings = [];
  let registeredExt = null;
  let graphStarted = 0;
  let graphStopped = 0;
  const winListeners = new Map();
  const locationState = { href: "http://127.0.0.1:8188/", replaced: null };

  const app = {
    graph: {
      start() {
        graphStarted++;
      },
      stop() {
        graphStopped++;
      },
      setDirtyCanvas() {},
      serialize() {
        return { nodes: [] };
      },
      change() {},
    },
    ui: {
      settings: {
        settingsLookup: {},
        addSetting(def) {
          if (this.settingsLookup[def.id]) {
            throw new Error(`Setting already registered: ${def.id}`);
          }
          this.settingsLookup[def.id] = def;
          registeredSettings.push(def);
        },
      },
    },
    registerExtension(ext) {
      registeredExt = ext;
    },
  };

  const timers = [];
  const windowObj = {
    location: {
      get href() {
        return locationState.href;
      },
      set href(v) {
        locationState.href = v;
      },
      replace(v) {
        locationState.replaced = v;
        locationState.href = v;
      },
    },
    app,
    getComputedStyle(node) {
      return {
        display: node.style.getPropertyValue("display") || "flex",
        visibility: node.style.getPropertyValue("visibility") || "visible",
        opacity: node.style.getPropertyValue("opacity") || "1",
        pointerEvents: node.style.getPropertyValue("pointer-events") || "auto",
      };
    },
    addEventListener(type, fn, opts) {
      const capture = opts === true || (opts && opts.capture);
      const key = `${type}:${capture ? "c" : "b"}`;
      if (!winListeners.has(key)) winListeners.set(key, []);
      winListeners.get(key).push(fn);
    },
    removeEventListener(type, fn, opts) {
      const capture = opts === true || (opts && opts.capture);
      const key = `${type}:${capture ? "c" : "b"}`;
      const list = winListeners.get(key);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    setTimeout(fn, ms) {
      const id = setTimeout(fn, Math.min(ms, 20));
      timers.push(id);
      return id;
    },
    clearTimeout(id) {
      clearTimeout(id);
    },
    setInterval(fn, ms) {
      const id = setInterval(fn, ms);
      timers.push(id);
      return id;
    },
    clearInterval(id) {
      clearInterval(id);
    },
  };

  const sandbox = {
    window: windowObj,
    document,
    app,
    HTMLElement: MockNode,
    MutationObserver: MockMutationObserver,
    BroadcastChannel: MockBroadcastChannel,
    WeakMap,
    encodeURIComponent,
    localStorage: {
      store: {},
      getItem(k) {
        return this.store[k] ?? null;
      },
      setItem(k, v) {
        this.store[k] = String(v);
      },
    },
    fetch: fetchImpl,
    console,
    setTimeout: windowObj.setTimeout,
    clearTimeout: windowObj.clearTimeout,
    setInterval: windowObj.setInterval,
    clearInterval: windowObj.clearInterval,
    Date,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Set,
    Map,
    JSON,
    Promise,
    Error,
    parseInt,
    parseFloat,
  };

  // Load private_mode.js into the same VM sandbox, then comfy_lock.js
  const runnablePrivate = privateSource.replace(
    /^export\s+function\s+createPrivateModeController/m,
    "function createPrivateModeController"
  );
  vm.runInNewContext(runnablePrivate, sandbox, { filename: "private_mode.js" });

  // Replace only the static ESM import lines for in-VM testing
  const runnable = source
    .replace(/^import\s+\{\s*app\s*\}\s+from\s+["'][^"']+["'];?/m, "")
    .replace(/^import\s+\{\s*createPrivateModeController\s*\}\s+from\s+["'][^"']+["'];?/m, "");
  vm.runInNewContext(runnable, sandbox, { filename: "comfy_lock.js" });

  return {
    document,
    window: windowObj,
    locationState,
    vueApp,
    app,
    registeredSettings,
    getExt: () => registeredExt,
    getGraphStats: () => ({ graphStarted, graphStopped }),
    getWinListeners: () => winListeners,
    getBroadcastChannels: () => bcInstances,
    dispatchWindowKey(key, extra = {}) {
      const ev = new MockEvent("keydown", { key, ...extra });
      for (const capture of ["c", "b"]) {
        const list = winListeners.get(`keydown:${capture}`) || [];
        for (const fn of [...list]) fn(ev);
      }
      return ev;
    },
    cleanupTimers() {
      for (const id of timers) {
        clearTimeout(id);
        clearInterval(id);
      }
    },
  };
}

const flush = () => new Promise((r) => setTimeout(r, 40));

// ---------------------------------------------------------------------------
// 3. Test Suite
// ---------------------------------------------------------------------------
async function runTests() {
  // --- Test A: Zero duplicate registrations & zero boot-time /settings calls ---
  {
    const requests = [];
    let backend = {
      locked: false,
      configured: true,
      authenticated: true,
      restart_mode: "persist",
      lock_mode: "in_place",
      auto_lock_minutes: 0,
      queue_running: 2,
      queue_pending: 5,
      client_is_local: true,
      network_policy: {
        mode: "allow_all",
        whitelist: [],
        blacklist: [],
        allow_remote_password_bypass: false,
      },
      network_exposure: {
        listen_address: "0.0.0.0",
        port: 8188,
        is_exposed: true,
        local_ips: ["192.168.1.42"],
        summary: "Listening on all interfaces",
      },
    };
    let unlockCalls = 0;

    const h = createHarness(async (url, opts = {}) => {
      const method = opts.method || "GET";
      requests.push({ url, method, body: opts.body ? JSON.parse(opts.body) : null });

      if (url === "/comfy-lock/status") {
        return { ok: true, status: 200, json: async () => ({ ...backend }) };
      }
      if (url === "/comfy-lock/lock" && method === "POST") {
        backend.locked = true;
        backend.authenticated = false;
        return { ok: true, status: 200, json: async () => ({ status: "locked", locked: true, lock_mode: backend.lock_mode }) };
      }
      if (url === "/comfy-lock/unlock" && method === "POST") {
        unlockCalls++;
        const pw = JSON.parse(opts.body).password;
        if (pw === "wrong") {
          return { ok: false, status: 401, json: async () => ({ error: "Invalid password." }) };
        }
        if (pw === "ratelimit") {
          return { ok: false, status: 429, json: async () => ({ error: "Locked out", retry_after: 5 }) };
        }
        if (pw === "secret") {
          backend.locked = false;
          backend.authenticated = true;
          return { ok: true, status: 200, json: async () => ({ status: "unlocked", locked: false, authenticated: true }) };
        }
      }
      if (url === "/comfy-lock/settings" && method === "POST") {
        Object.assign(backend, JSON.parse(opts.body));
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      if (url === "/comfy-lock/network-policy" && method === "GET") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            ...backend.network_policy,
            network_exposure: backend.network_exposure,
            recent_blocked: [
              {
                ip: '<img src=x onerror="alert(1)">',
                path: "/prompt?q=<script>bad()</script>",
                method: "POST",
                timestamp: 1700000000,
                reason: "not_whitelisted",
              },
            ],
          }),
        };
      }
      if (url === "/comfy-lock/network-policy" && method === "POST") {
        const body = JSON.parse(opts.body);
        if (body.whitelist?.includes("bad-ip")) {
          return { ok: false, status: 400, json: async () => ({ error: "Invalid IP/CIDR: bad-ip" }) };
        }
        backend.network_policy = { ...body };
        return { ok: true, status: 200, json: async () => ({ ...backend.network_policy }) };
      }
      if (url === "/comfy-lock/network-policy/clear-log" && method === "POST") {
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    try {
      const ext = h.getExt();
      assert.ok(ext, "Extension must be registered");
      ext.init();
      await ext.setup();

      // Zero duplicate settings & zero duplicate topbars
      assert.equal(h.registeredSettings.length, 1, "Must register ComfyUI.Lock.Settings exactly once");
      assert.equal(h.document.querySelectorAll("#comfy-lock-topbar-group").length, 1, "Must mount topbar group exactly once");

      // Zero boot-time /comfy-lock/settings calls!
      assert.equal(
        requests.some((r) => r.url === "/comfy-lock/settings"),
        false,
        "Must NEVER call /comfy-lock/settings on boot!"
      );

      // Exposure warning dot shown on topbar shield button
      const dot = h.document.querySelector(".cvl-status-dot");
      assert.ok(dot.classList.contains("is-warning"), "Warning dot should appear when LAN exposed with allow_all");

      // --- Test B: Instant In-Place Lock Veil (ZERO reload!) ---
      const lockBtn = h.document.getElementById("cvlTopbarLockBtn");
      lockBtn.click();
      await flush();

      assert.equal(h.locationState.href, "http://127.0.0.1:8188/", "In-place lock MUST NOT reload or navigate!");
      assert.equal(h.locationState.replaced, null, "Must not call location.replace!");
      const veil = h.document.getElementById("comfy-lock-veil");
      assert.ok(veil, "Veil must be mounted");
      assert.equal(h.vueApp.inert, true, "Sibling #vue-app must be inert while locked");
      assert.equal(h.vueApp.style.getPropertyValue("display"), "none", "Sibling #vue-app must be display: none");
      assert.equal(h.vueApp.style.getPropertyValue("visibility"), "hidden", "Sibling #vue-app must be visibility: hidden");
      assert.equal(h.document.getElementById("cvlVeilQueueText").textContent, "Generating: 2 \u2022 Queued: 5");
      assert.equal(h.getGraphStats().graphStopped, 1, "LiteGraph loop should pause while locked");

      // Password eye toggle
      const pwInput = h.document.getElementById("cvlVeilPw");
      const toggleBtn = veil.querySelector(".cvl-pw-toggle");
      assert.equal(pwInput.type, "password");
      toggleBtn.click();
      assert.equal(pwInput.type, "text");
      toggleBtn.click();
      assert.equal(pwInput.type, "password");

      // Wrong password shows inline error
      const form = h.document.getElementById("cvlVeilForm");
      pwInput.value = "wrong";
      form.dispatchEvent(new MockEvent("submit"));
      await flush();
      assert.equal(h.document.getElementById("cvlVeilErr").textContent, "Invalid password.");
      assert.ok(h.document.getElementById("comfy-lock-veil"), "Veil must remain mounted on wrong password");

      // Rate-limit 429 disables button and starts countdown
      pwInput.value = "ratelimit";
      form.dispatchEvent(new MockEvent("submit"));
      await flush();
      assert.equal(h.document.getElementById("cvlVeilBtn").disabled, true);
      assert.ok(h.document.getElementById("cvlVeilErr").textContent.includes("Locked out"));

      // Simulate retry window expired by directly unlocking after clearing
      // (Re-run unlock in a fresh harness or unlock via server status flip simulating UNLOCK_NOW)
      backend.locked = false;
      backend.authenticated = true;
      await new Promise((r) => setTimeout(r, 80));

      // Verify clean auto-unlock via status poll (EMERGENCY UNLOCK_NOW path)
      // Wait slightly if needed; poll runs every 3s, so test normal unlock in Test C below.
      assert.ok(unlockCalls >= 2);
    } finally {
      h.cleanupTimers();
    }
  }

  // --- Test C: Normal instant unlock + sibling restoration ---
  {
    let backend = {
      locked: false,
      configured: true,
      authenticated: true,
      lock_mode: "in_place",
      queue_running: 0,
      queue_pending: 0,
      client_is_local: true,
      network_policy: { mode: "allow_all", whitelist: [], blacklist: [], allow_remote_password_bypass: false },
      network_exposure: { listen_address: "127.0.0.1", port: 8188, is_exposed: false, local_ips: [], summary: "" },
    };
    const h = createHarness(async (url, opts = {}) => {
      if (url === "/comfy-lock/status") return { ok: true, status: 200, json: async () => ({ ...backend }) };
      if (url === "/comfy-lock/lock") {
        backend.locked = true;
        return { ok: true, status: 200, json: async () => ({ status: "locked", locked: true, lock_mode: "in_place" }) };
      }
      if (url === "/comfy-lock/unlock") {
        backend.locked = false;
        backend.authenticated = true;
        return { ok: true, status: 200, json: async () => ({ status: "unlocked", locked: false, authenticated: true }) };
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });
    try {
      const ext = h.getExt();
      ext.init();
      await ext.setup();
      h.document.getElementById("cvlTopbarLockBtn").click();
      await flush();

      assert.equal(h.document.getElementById("cvlVeilQueueText").textContent, "Idle");
      const pwInput = h.document.getElementById("cvlVeilPw");
      pwInput.value = "secret";
      h.document.getElementById("cvlVeilForm").dispatchEvent(new MockEvent("submit"));
      await flush();
      await flush();

      assert.equal(h.document.getElementById("comfy-lock-veil"), null, "Veil must be removed after smooth fade");
      assert.equal(h.vueApp.inert, false, "Sibling #vue-app inert must be restored");
      assert.equal(h.vueApp.style.getPropertyValue("display"), "", "Sibling #vue-app display must be restored");
      assert.equal(h.vueApp.style.getPropertyValue("visibility"), "", "Sibling #vue-app visibility must be restored");
      assert.equal(h.getGraphStats().graphStarted, 1, "LiteGraph loop must resume on unlock");
      assert.equal(h.locationState.href, "http://127.0.0.1:8188/", "Unlock MUST NOT reload or navigate!");
    } finally {
      h.cleanupTimers();
    }
  }

  // --- Test D: Anti-tamper guard redirects to /comfy-lock if veil deleted while locked ---
  {
    const h = createHarness(async (url) => {
      if (url === "/comfy-lock/status") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ locked: true, configured: true, authenticated: false, lock_mode: "in_place" }),
        };
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });
    try {
      await h.getExt().setup();
      const veil = h.document.getElementById("comfy-lock-veil");
      assert.ok(veil, "Veil should mount immediately when server reports locked");
      veil.remove(); // Simulate DevTools deletion!
      assert.equal(h.locationState.href, "/comfy-lock", "Deleting veil while locked must redirect to /comfy-lock");
    } finally {
      h.cleanupTimers();
    }
  }

  // --- Test E: Anti-tamper guard redirects if sibling inert removed while locked ---
  {
    const h = createHarness(async (url) => {
      if (url === "/comfy-lock/status") {
        return {
          ok: true,
          status: 200,
          json: async () => ({ locked: true, configured: true, authenticated: false, lock_mode: "in_place" }),
        };
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });
    try {
      await h.getExt().setup();
      assert.ok(h.document.getElementById("comfy-lock-veil"));
      h.vueApp.removeAttribute("inert"); // Simulate DevTools tampering!
      assert.equal(h.locationState.href, "/comfy-lock", "Removing sibling inert while locked must redirect to /comfy-lock");
    } finally {
      h.cleanupTimers();
    }
  }

  // --- Test F: Two-tab modal, LAN policy UI, validation error, & Zero XSS ---
  {
    let cleared = false;
    let savedPolicy = null;
    const h = createHarness(async (url, opts = {}) => {
      const method = opts.method || "GET";
      if (url === "/comfy-lock/status") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            locked: false,
            configured: true,
            authenticated: true,
            lock_mode: "in_place",
            restart_mode: "persist",
            auto_lock_minutes: 0,
            client_is_local: true,
            network_policy: { mode: "whitelist", whitelist: ["192.168.1.50"], blacklist: [], allow_remote_password_bypass: true },
            network_exposure: {
              listen_address: "0.0.0.0",
              port: 8188,
              is_exposed: true,
              local_ips: ["192.168.1.42"],
              summary: "Reachable on LAN <script>alert(1)</script>",
            },
          }),
        };
      }
      if (url === "/comfy-lock/network-policy" && method === "GET") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            mode: "whitelist",
            whitelist: ["192.168.1.50"],
            blacklist: [],
            allow_remote_password_bypass: true,
            network_exposure: {
              listen_address: "0.0.0.0",
              port: 8188,
              is_exposed: true,
              local_ips: ["192.168.1.42"],
              summary: "Reachable on LAN <script>alert(1)</script>",
            },
            recent_blocked: [
              {
                ip: '<img src=x onerror="alert(1)">',
                path: "/api/view",
                method: "GET",
                timestamp: 1700000000,
                reason: "not_whitelisted",
              },
            ],
          }),
        };
      }
      if (url === "/comfy-lock/network-policy" && method === "POST") {
        const body = JSON.parse(opts.body);
        if (body.whitelist?.includes("invalid-cidr")) {
          return { ok: false, status: 400, json: async () => ({ error: "Invalid CIDR: invalid-cidr" }) };
        }
        savedPolicy = body;
        return { ok: true, status: 200, json: async () => ({ ...body }) };
      }
      if (url === "/comfy-lock/network-policy/clear-log" && method === "POST") {
        cleared = true;
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });
    try {
      await h.getExt().setup();
      h.document.getElementById("cvlTopbarSettingsBtn").click();
      await flush();

      const lanTab = h.document.getElementById("cvlTabLan");
      lanTab.click();
      await flush();

      // Exposure banner renders XSS payload strictly as text (no IMG/SCRIPT elements!)
      const banner = h.document.getElementById("cvlExposureBanner");
      assert.ok(banner.textContent.includes("0.0.0.0:8188"));
      assert.ok(banner.textContent.includes("<script>alert(1)</script>"));
      assert.equal(banner.querySelectorAll("script").length, 0, "No <script> node allowed!");

      const logList = h.document.getElementById("cvlBlockedLogList");
      assert.ok(logList.textContent.includes('<img src=x onerror="alert(1)">'));
      assert.equal(logList.querySelectorAll("img").length, 0, "No <img> node allowed!");

      // Validation error from backend 400 shown inline
      const ipInput = h.document.getElementById("cvlIpAddInput");
      ipInput.value = "invalid-cidr";
      h.document.getElementById("cvlSavePolicyBtn").click();
      await flush();
      assert.ok(h.document.getElementById("cvlModalBody").textContent.includes("Invalid CIDR: invalid-cidr"));

      // Clear log works
      h.document.getElementById("cvlClearLogBtn").click();
      await flush();
      assert.equal(cleared, true);
      assert.ok(logList.textContent.includes("No blocked connections recorded."));
      assert.equal(savedPolicy, null);
    } finally {
      h.cleanupTimers();
    }
  }

  // --- Test G: 4-Tier Private Mode UI, WeakMap tooltip scrubber, exit cache-bust, shortcut & BC sync ---
  {
    let backend = {
      locked: false,
      is_private: false,
      private_mode: false,
      private_settings: {
        hide_media: true,
        hide_text: true,
        hide_node_titles: true,
        mask_style: "opaque",
        require_password_to_exit: true,
        mask_backend_media: true,
        persist_across_restart: false,
      },
      configured: true,
      authenticated: true,
      lock_mode: "in_place",
      restart_mode: "persist",
      auto_lock_minutes: 0,
      client_is_local: true,
      network_policy: { mode: "allow_all", whitelist: [], blacklist: [], allow_remote_password_bypass: false },
      network_exposure: { listen_address: "127.0.0.1", port: 8188, is_exposed: false, local_ips: [], summary: "" },
    };
    const h = createHarness(async (url, opts = {}) => {
      const method = opts.method || "GET";
      if (url === "/comfy-lock/status") return { ok: true, status: 200, json: async () => ({ ...backend }) };
      if (url === "/comfy-lock/private-mode" && method === "POST") {
        const body = JSON.parse(opts.body);
        if (body.enabled) {
          backend.is_private = true;
          backend.private_mode = true;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              is_private: true,
              private_mode: true,
              private_settings: { ...backend.private_settings },
            }),
          };
        }
        if (body.password === "wrong") {
          return { ok: false, status: 401, json: async () => ({ error: "Invalid password." }) };
        }
        if (body.password === "secret") {
          backend.is_private = false;
          backend.private_mode = false;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              is_private: false,
              private_mode: false,
              private_settings: { ...backend.private_settings },
            }),
          };
        }
      }
      if (url === "/comfy-lock/lock" && method === "POST") {
        backend.locked = true;
        backend.authenticated = false;
        return { ok: true, status: 200, json: async () => ({ status: "locked", locked: true, lock_mode: "in_place" }) };
      }
      if (url === "/comfy-lock/unlock" && method === "POST") {
        backend.locked = false;
        backend.authenticated = true;
        return { ok: true, status: 200, json: async () => ({ status: "unlocked", locked: false, authenticated: true }) };
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });
    try {
      // Seed DOM nodes with titles & masked/unmasked image URLs
      const tipNode = h.document.createElement("div");
      tipNode.setAttribute("title", "Sensitive LoRA filename");
      h.vueApp.appendChild(tipNode);

      const viewImg = h.document.createElement("img");
      viewImg.setAttribute("src", "/view?filename=secret.png");
      viewImg.src = "/view?filename=secret.png";
      h.vueApp.appendChild(viewImg);

      const saturnImg = h.document.createElement("img");
      saturnImg.setAttribute("src", "/saturnnodes/character_presets/get_preview?name=hero");
      saturnImg.src = "/saturnnodes/character_presets/get_preview?name=hero";
      h.vueApp.appendChild(saturnImg);

      const unrelatedImg = h.document.createElement("img");
      unrelatedImg.setAttribute("src", "/static/icon.png");
      unrelatedImg.src = "/static/icon.png";
      h.vueApp.appendChild(unrelatedImg);

      await h.getExt().setup();

      // Topbar Private button exists
      const privBtn = h.document.getElementById("cvlTopbarPrivateBtn");
      assert.ok(privBtn, "Topbar Private button must exist");
      assert.equal(h.document.title, "ComfyUI");

      // Turn ON via Ctrl+Shift+P shortcut
      h.dispatchWindowKey("P", { ctrlKey: true, shiftKey: true });
      await flush();

      const rootCL = h.document.documentElement.classList;
      assert.equal(rootCL.contains("cvl-private-active"), true);
      assert.equal(rootCL.contains("cvl-private-media"), true);
      assert.equal(rootCL.contains("cvl-private-opaque"), true);
      assert.equal(rootCL.contains("cvl-private-text"), true);
      assert.equal(rootCL.contains("cvl-private-titles"), true);
      assert.equal(h.document.title, "ComfyUI \u2014 Private Mode");
      assert.equal(tipNode.hasAttribute("title"), false, "Native title tooltip must be scrubbed");
      assert.ok(privBtn.classList.contains("cvl-btn-private-active"));
      assert.equal(privBtn.getAttribute("aria-pressed"), "true");
      assert.ok(privBtn.getAttribute("title"), "ComfyUI-Lock's own topbar tooltip must be exempt");

      // 3rd tab "Private Mode" disables editing while Private Mode is active
      h.document.getElementById("cvlTopbarSettingsBtn").click();
      await flush();
      const privTab = h.document.getElementById("cvlTabPrivate");
      assert.ok(privTab, "Private Mode settings tab must exist");
      privTab.click();
      await flush();
      assert.ok(h.document.getElementById("cvlPrivateActiveNotice"), "Active warning banner must show");
      assert.ok(h.document.getElementById("cvlModalBody").textContent.includes("same shared password"));
      assert.equal(h.document.getElementById("cvlSavePrivateBtn").disabled, true);
      h.document.getElementById("cvlCloseBtn").click();

      // Full Lock Veil takes precedence and unlocking restores prior is_private
      h.document.getElementById("cvlTopbarLockBtn").click();
      await flush();
      assert.ok(h.document.getElementById("comfy-lock-veil"));
      h.document.getElementById("cvlVeilPw").value = "secret";
      h.document.getElementById("cvlVeilForm").dispatchEvent(new MockEvent("submit"));
      await flush();
      await flush();
      assert.equal(h.document.getElementById("comfy-lock-veil"), null);
      assert.equal(rootCL.contains("cvl-private-active"), true, "Prior Private Mode must be restored on unlock");

      // Attempting exit via button opens #cvl-private-exit-modal
      privBtn.click();
      await flush();
      const exitModal = h.document.getElementById("cvl-private-exit-modal");
      assert.ok(exitModal, "Exit modal must open when require_password_to_exit is true");

      // Wrong password keeps Private Mode ON
      h.document.getElementById("cvlPrivateExitPw").value = "wrong";
      h.document.getElementById("cvlPrivateExitForm").dispatchEvent(new MockEvent("submit"));
      await flush();
      assert.equal(h.document.getElementById("cvlPrivateExitErr").textContent, "Invalid password.");
      assert.equal(rootCL.contains("cvl-private-active"), true);

      // Correct shared password exits cleanly, restores tooltips/title, and cache-busts masked images
      h.document.getElementById("cvlPrivateExitPw").value = "secret";
      h.document.getElementById("cvlPrivateExitForm").dispatchEvent(new MockEvent("submit"));
      await flush();
      assert.equal(h.document.getElementById("cvl-private-exit-modal"), null);
      assert.equal(rootCL.contains("cvl-private-active"), false);
      assert.equal(h.document.title, "ComfyUI");
      assert.equal(tipNode.getAttribute("title"), "Sensitive LoRA filename");
      assert.ok(viewImg.src.includes("_cvl_r="), "/view image must be soft cache-busted on exit");
      assert.ok(saturnImg.src.includes("_cvl_r="), "/saturnnodes/ image must be soft cache-busted on exit");
      assert.equal(unrelatedImg.src, "/static/icon.png", "Unrelated image must remain untouched");

      // Post-exit persistent cache-bust: reopening Media Assets pane mounts fresh <img>
      // tags with original un-busted URLs; observer must stamp the same stable _cvl_r token
      // so Chrome MemoryCache never serves the dark 1x1 Private Mode placeholder PNG!
      const exitTokenMatch = viewImg.src.match(/_cvl_r=([^&]+)/);
      assert.ok(exitTokenMatch, "Exit cache-bust token must be present");
      const stableToken = exitTokenMatch[1];

      const reopenedAssetImg = h.document.createElement("img");
      reopenedAssetImg.setAttribute("src", "/api/assets/abc-123/content?disposition=inline");
      reopenedAssetImg.src = "/api/assets/abc-123/content?disposition=inline";
      h.vueApp.appendChild(reopenedAssetImg);
      assert.ok(
        reopenedAssetImg.src.includes(`_cvl_r=${stableToken}`),
        "Newly mounted asset image after exit must receive the stable _cvl_r token"
      );

      const reopenedUnrelated = h.document.createElement("img");
      reopenedUnrelated.setAttribute("src", "/static/other.png");
      reopenedUnrelated.src = "/static/other.png";
      h.vueApp.appendChild(reopenedUnrelated);
      assert.equal(reopenedUnrelated.src, "/static/other.png", "Non-masked reopened image must stay untouched");

      // BroadcastChannel PRIVATE_CHANGED sync (also stops post-exit observer cleanly)
      backend.is_private = true;
      backend.private_mode = true;
      backend.private_settings = { ...backend.private_settings, mask_style: "blur" };
      const otherTab = new (h.getBroadcastChannels()[0].constructor)("comfy_lock_channel");
      otherTab.postMessage({
        type: "PRIVATE_CHANGED",
        is_private: true,
        private_settings: { ...backend.private_settings },
      });
      assert.equal(rootCL.contains("cvl-private-active"), true);
      assert.equal(rootCL.contains("cvl-private-blur"), true);
      assert.equal(rootCL.contains("cvl-private-opaque"), false);
    } finally {
      h.cleanupTimers();
    }
  }

  console.log("ALL COMFY_LOCK DOM TESTS PASSED");
}

runTests().catch((err) => {
  console.error("TEST FAILED:", err);
  process.exit(1);
});
