//! Surge / Loon dialect JS Shim (`$request`, `$response`, `$argument`, `$done`,
//! `$httpClient`, `$persistentStore`, `$notification`).

pub const SURGE_SHIM_BOOTSTRAP: &str = r#"
(function() {
  const input = globalThis.__XO_INPUT || {};
  const headersObj = {};
  if (Array.isArray(input.headers)) {
    for (const [k, v] of input.headers) {
      headersObj[k] = v;
    }
  }
  const req = {
    url: input.url || "",
    method: input.method || "GET",
    headers: headersObj,
    body: input.body === undefined ? null : input.body
  };
  const resp = {
    status: input.status || 200,
    headers: headersObj,
    body: input.body === undefined ? null : input.body
  };
  globalThis.$request = req;
  globalThis.$response = resp;
  globalThis.$argument = input.argument || "";

  let doneCalled = false;
  let result = { status: null, headers: null, body: null };
  globalThis.$done = function(obj) {
    if (doneCalled) return;
    doneCalled = true;
    if (obj && typeof obj === "object") {
      if (typeof obj.status === "number") result.status = obj.status;
      if (obj.headers && typeof obj.headers === "object") {
        result.headers = Object.entries(obj.headers).map(([k, v]) => [String(k), String(v)]);
      }
      if (typeof obj.body === "string") result.body = obj.body;
    }
  };

  const memStore = Object.create(null);
  globalThis.$persistentStore = {
    read: function(key) { return Object.prototype.hasOwnProperty.call(memStore, key) ? memStore[key] : null; },
    write: function(val, key) { memStore[String(key)] = String(val); return true; }
  };
  globalThis.$notification = {
    post: function(_title, _subtitle, _body) {}
  };
  globalThis.$httpClient = {
    get: function(_opts, cb) { if (typeof cb === "function") cb("subrequest deferred to host", null, ""); },
    post: function(_opts, cb) { if (typeof cb === "function") cb("subrequest deferred to host", null, ""); },
    put: function(_opts, cb) { if (typeof cb === "function") cb("subrequest deferred to host", null, ""); },
    delete: function(_opts, cb) { if (typeof cb === "function") cb("subrequest deferred to host", null, ""); },
    head: function(_opts, cb) { if (typeof cb === "function") cb("subrequest deferred to host", null, ""); }
  };
  globalThis.__xo_collect_result = function() {
    return {
      status: result.status,
      headers: result.headers,
      body: result.body,
      done_called: doneCalled,
      atomics_present: typeof globalThis.Atomics !== "undefined"
    };
  };
})();
"#;
