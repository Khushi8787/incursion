
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, "public");
const DATA_DIR = path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "records.json");
const KEY_FILE = path.join(DATA_DIR, "signing-key.pem");
fs.mkdirSync(DATA_DIR, { recursive: true });

function loadDb() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, "utf8")); }
  catch { return { records: [], events: [] }; }
}
let db = loadDb();
function saveDb() { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2)); }

let privateKey, publicKey;
if (fs.existsSync(KEY_FILE)) {
  privateKey = fs.readFileSync(KEY_FILE, "utf8");
  publicKey = crypto.createPublicKey(privateKey);
} else {
  const pair = crypto.generateKeyPairSync("ed25519");
  privateKey = pair.privateKey.export({ type: "pkcs8", format: "pem" });
  publicKey = pair.publicKey;
  fs.writeFileSync(KEY_FILE, privateKey);
}
const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });

const sha = value => crypto.createHash("sha256").update(value).digest("hex");
const canonical = obj => JSON.stringify(obj);
function leafHash(record) { return sha("leaf:" + canonical(record)); }
function parentHash(a, b) { return sha("node:" + a + b); }
function merkleRoot(leaves) {
  if (!leaves.length) return sha("");
  let level = leaves.slice();
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(i + 1 < level.length ? parentHash(level[i], level[i+1]) : level[i]);
    level = next;
  }
  return level[0];
}
function inclusionProof(leaves, index) {
  let level = leaves.slice(), idx = index, proof = [];
  while (level.length > 1) {
    const sibling = idx ^ 1;
    if (sibling < level.length) proof.push({ side: sibling < idx ? "left" : "right", hash: level[sibling] });
    const next = [];
    for (let i = 0; i < level.length; i += 2)
      next.push(i + 1 < level.length ? parentHash(level[i], level[i+1]) : level[i]);
    idx = Math.floor(idx / 2);
    level = next;
  }
  return proof;
}
function verifyProof(record, proof, root) {
  let h = leafHash(record);
  for (const p of proof) h = p.side === "left" ? parentHash(p.hash, h) : parentHash(h, p.hash);
  return h === root;
}
function checkpoint() {
  const leaves = db.records.map(leafHash);
  const body = { treeSize: leaves.length, rootHash: merkleRoot(leaves), timestamp: new Date().toISOString() };
  const signature = crypto.sign(null, Buffer.from(canonical(body)), privateKey).toString("base64");
  return { ...body, signature, publicKey: publicKeyPem };
}
function makeProof(id) {
  const index = db.records.findIndex(r => r.id === id);
  if (index < 0) return null;
  const leaves = db.records.map(leafHash);
  const cp = checkpoint();
  const proof = inclusionProof(leaves, index);
  return { record: db.records[index], index, proof, checkpoint: cp, valid: verifyProof(db.records[index], proof, cp.rootHash) };
}
function send(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*" });
  res.end(JSON.stringify(data));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", c => raw += c);
    req.on("end", () => { try { resolve(JSON.parse(raw || "{}")); } catch(e) { reject(e); } });
  });
}
function safeRecord(r) {
  return { id:r.id, title:r.title, department:r.department, type:r.type, issuedAt:r.issuedAt,
    version:r.version, status:r.status, previousId:r.previousId || null, hash:leafHash(r) };
}
const mime = { ".html":"text/html", ".css":"text/css", ".js":"text/javascript", ".json":"application/json", ".svg":"image/svg+xml" };

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") { res.writeHead(204, {"Access-Control-Allow-Origin":"*", "Access-Control-Allow-Methods":"GET,POST,OPTIONS", "Access-Control-Allow-Headers":"Content-Type"}); return res.end(); }
  const url = new URL(req.url, `http://${req.headers.host}`);
  try {
    if (url.pathname === "/api/state") {
      return send(res, 200, { records: db.records.map(safeRecord), checkpoint: checkpoint(), events: db.events.slice(-30).reverse() });
    }
    if (url.pathname === "/api/record" && req.method === "POST") {
      const b = await readBody(req);
      if (!b.title || !b.department || !b.type) return send(res, 400, { error:"Please provide a title, department and record type." });
      const rec = { id:"BTL-" + Date.now().toString(36).toUpperCase() + "-" + crypto.randomBytes(2).toString("hex").toUpperCase(),
        title:String(b.title).slice(0,100), department:String(b.department).slice(0,80), type:String(b.type),
        issuedAt:new Date().toISOString(), version:1, status:"active", previousId:null };
      db.records.push(rec); db.events.push({ time:new Date().toISOString(), action:"RECORD_APPENDED", id:rec.id, detail:"New record committed to the append-only log." }); saveDb();
      return send(res, 201, { record:safeRecord(rec), proof:makeProof(rec.id) });
    }
    if (url.pathname.startsWith("/api/proof/")) {
      const proof = makeProof(decodeURIComponent(url.pathname.split("/").pop()));
      return proof ? send(res,200,proof) : send(res,404,{error:"Record not found"});
    }
    if (url.pathname === "/api/version" && req.method === "POST") {
      const b = await readBody(req);
      const previous = db.records.find(r => r.id === b.id);
      if (!previous) return send(res,404,{error:"Original record not found"});
      const chain = db.records.filter(r => r.chainId === (previous.chainId || previous.id) || r.id === previous.id);
      const latest = chain[chain.length-1] || previous;
      const rec = { ...latest, id:"BTL-" + Date.now().toString(36).toUpperCase() + "-" + crypto.randomBytes(2).toString("hex").toUpperCase(),
        title:String(b.title || latest.title).slice(0,100), issuedAt:new Date().toISOString(),
        version:latest.version+1, status:b.action === "revoke" ? "revoked" : "active",
        previousId:latest.id, chainId:latest.chainId || latest.id };
      db.records.push(rec); db.events.push({ time:new Date().toISOString(), action:b.action === "revoke" ? "REVOKED" : "CORRECTION_APPENDED", id:rec.id, detail:`Version ${rec.version} appended; prior versions retained.` }); saveDb();
      return send(res,201,{record:safeRecord(rec),proof:makeProof(rec.id)});
    }
    if (url.pathname === "/api/tamper" && req.method === "POST") {
      const b = await readBody(req);
      const rec = db.records.find(r => r.id === b.id);
      if (!rec) return send(res,404,{error:"Record not found"});
      rec.title = "UNAUTHORIZED ALTERATION — " + rec.title;
      saveDb();
      const currentLeaves = db.records.map(leafHash);
      db.events.push({ time:new Date().toISOString(), action:"TAMPER_SIMULATED", id:rec.id, detail:"Demo-only mutation made outside the append workflow." }); saveDb();
      return send(res,200,{tampered:true, recomputedRoot:merkleRoot(currentLeaves), message:"The record no longer matches the previously issued proof/checkpoint. This demonstrates why a trusted checkpoint must be retained independently."});
    }
    if (url.pathname === "/api/reset" && req.method === "POST") {
      db = { records:[], events:[] }; saveDb();
      return send(res,200,{ok:true});
    }
    if (url.pathname === "/api/export") {
      const data = JSON.stringify({ records:db.records, checkpoint:checkpoint(), publicKey:publicKeyPem }, null, 2);
      res.writeHead(200, {"Content-Type":"application/json", "Content-Disposition":'attachment; filename="bharat-trust-log-export.json"'}); return res.end(data);
    }
    let file = url.pathname === "/" ? "index.html" : decodeURIComponent(url.pathname.slice(1));
    const full = path.join(PUBLIC, file);
    if (!full.startsWith(PUBLIC) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) return send(res,404,{error:"Not found"});
    res.writeHead(200, {"Content-Type":mime[path.extname(full)] || "application/octet-stream"}); fs.createReadStream(full).pipe(res);
  } catch(e) { console.error(e); send(res,500,{error:"Something went wrong. Check the terminal for details."}); }
});
server.listen(PORT, () => console.log(`Bharat Trust Log is running at http://localhost:${PORT}`));
