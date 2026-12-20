//! Quantumult X dialect JS Shim (`$request`, `$response`, `$done`, `$task.fetch`,
//! `$prefs`, `$notify`).

pub const QX_SHIM_BOOTSTRAP: &str = r#"
(function() {
  const input = globalThis.__XO_INPUT || {};
  const headersObj = {};
  if (Array.isArray(input.headers)) {
    for (const [k, v] of input.headers) {
      headersObj[k] = v;
    }
  }
  globalThis.$request = {
    url: input.url || "",
    method: input.method || "GET",
    headers: headersObj,
    body: input.body === undefined ? null : input.body
  };
  globalThis.$response = {
    statusCode: input.status || 200,
    headers: headersObj,
    body: input.body === undefined ? null : input.body
  };

  let doneCalled = false;
  let result = { status: null, headers: null, body: null };
  globalThis.$done = function(obj) {
    if (doneCalled) return;
    doneCalled = true;
    if (obj && typeof obj === "object") {
      if (typeof obj.statusCode === "number") result.status = obj.statusCode;
      else if (typeof obj.status === "number") result.status = obj.status;
      if (obj.headers && typeof obj.headers === "object") {
        result.headers = Object.entries(obj.headers).map(([k, v]) => [String(k), String(v)]);
      }
      if (typeof obj.body === "string") result.body = obj.body;
    }
  };

  const memPrefs = Object.create(null);
  globalThis.$prefs = {
    valueForKey: function(k) { return Object.prototype.hasOwnProperty.call(memPrefs, k) ? memPrefs[k] : null; },
    setValueForKey: function(v, k) { memPrefs[String(k)] = String(v); return true; },
    removeValueForKey: function(k) { delete memPrefs[String(k)]; return true; }
  };
  globalThis.$notify = function(_title, _subtitle, _message) {};
  globalThis.$task = {
    fetch: function(_req) {
      return Promise.reject(new Error("subrequest deferred to host"));
    }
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
