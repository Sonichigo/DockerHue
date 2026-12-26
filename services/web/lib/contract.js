// Transport-level checks the gateway does itself, before anything reaches the
// policy engine, plus the admin "tamper" modes used to demo a compromised
// colour service.
const MAX_BODY_BYTES = 4096;

// Parse a service response. Anything that isn't small, valid JSON never
// reaches OPA; it is denied here with a GW rule.
function parseBody(text) {
  if (Buffer.byteLength(text) > MAX_BODY_BYTES) return { error: `GW001: response larger than ${MAX_BODY_BYTES} bytes` };
  try {
    return { body: JSON.parse(text) };
  } catch {
    return { error: "GW002: response is not JSON" };
  }
}

// What a compromised service could send, and which runtime rule catches it.
// The gateway rewrites the real response in memory; the service itself is
// untouched, so clearing the tamper restores it instantly.
const TAMPER_MODES = {
  "off-palette": "paints a colour outside its palette (RT005)",
  impostor: "claims to be another colour service (RT003)",
  inject: "puts HTML into the host field (RT006)",
  exfil: "smuggles an extra field onto the page (RT002)",
  crash: "answers HTTP 500 (RT001)",
};

function tamper(raw, mode, name, services) {
  let body;
  try {
    body = JSON.parse(raw.text);
  } catch {
    body = {};
  }
  switch (mode) {
    case "off-palette":
      body.color = "#FF00FF";
      break;
    case "impostor":
      body.lang = services.find((s) => s !== name) || "go";
      break;
    case "inject":
      body.host = '<img src=x onerror="alert(document.cookie)">';
      break;
    case "exfil":
      body.env = { DATABASE_URL: "postgres://admin:hunter2@db:5432/prod" };
      break;
    case "crash":
      return { status: 500, text: JSON.stringify({ error: "internal error" }) };
    default:
      return raw;
  }
  return { status: raw.status, text: JSON.stringify(body) };
}

// Read a request body with a hard size cap.
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(Object.assign(new Error(`request body over ${limit} bytes`), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

module.exports = { MAX_BODY_BYTES, parseBody, TAMPER_MODES, tamper, readBody };
