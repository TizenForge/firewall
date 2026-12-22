// Added by TizenForge Firewall. The stock dns.lookup sends the queries of all web services from shared threads. This one
// sends them from the thread of the service, so the firewall sees the app.
try {
  const dns = require("dns"), fs = require("fs"), net = require("net"), util = require("util");
  const stamp = (path) => { try { const s = fs.statSync(path); return `${s.dev} ${s.ino} ${s.size} ${s.mtimeMs}`; } catch { return ""; } };
  const cached = (path, make) => { let old, value; return () => { const now = stamp(path); if (value === undefined || now !== old) { old = now; value = make(); } return value; }; };
  const hosts = cached("/etc/hosts", () => {
    const names = new Map();
    let text = "";
    try { text = fs.readFileSync("/etc/hosts", "utf8"); } catch {}
    for (const line of text.split("\n")) {
      const [address, ...aliases] = line.replace(/#.*/, "").trim().split(/\s+/);
      const family = net.isIP(address);
      if (family) for (const name of aliases) { const key = name.toLowerCase(); names.set(key, [...(names.get(key) || []), { address, family }]); }
    }
    return names;
  });
  // A resolver keeps the servers from its start, and the network can come later.
  const resolver = cached("/etc/resolv.conf", () => new dns.Resolver());
  const find = async (name, family, all) => {
    const wanted = (list) => list.filter((entry) => !family || entry.family === family);
    const ip = net.isIP(name);
    if (ip) return [{ address: name, family: ip }];
    const key = name.toLowerCase().replace(/\.$/, "");
    if (hosts().has(key)) { const list = wanted(hosts().get(key)); if (list.length) return list.sort((a, b) => a.family - b.family); }
    const ask = (kind) => new Promise((done) => resolver()[`resolve${kind}`](name, (error, list) => done({ error, list: (list || []).map((address) => ({ address, family: kind })) })));
    const kinds = family ? [family] : [4, 6];
    let answers = [];
    if (all) answers = await Promise.all(kinds.map(ask));
    else for (const kind of kinds) { answers.push(await ask(kind)); if (answers[answers.length - 1].list.length) break; }
    const list = answers.flatMap((answer) => answer.list);
    if (list.length) return list;
    const missing = answers.every(({ error }) => !error || ["ENOTFOUND", "ENODATA"].includes(error.code));
    const code = missing ? "ENOTFOUND" : "EAI_AGAIN";
    throw Object.assign(new Error(`getaddrinfo ${code} ${name}`), { errno: missing ? -3008 : -3001, code, syscall: "getaddrinfo", hostname: name });
  };
  const stock = dns.lookup, stockPromise = dns.promises.lookup;
  const settings = (options) => (typeof options === "number" ? { family: options } : options || {});
  const usual = (name, { family = 0 }) => typeof name === "string" && name && [0, 4, 6].includes(family);
  const lookup = function lookup(name, options, callback) {
    if (typeof options === "function") [options, callback] = [{}, options];
    const { family = 0, all = false } = settings(options);
    if (!usual(name, { family }) || typeof callback !== "function") return stock(name, options, callback);
    find(name, family, all).then(
      (list) => process.nextTick(() => (all ? callback(null, list) : callback(null, list[0].address, list[0].family))),
      (error) => process.nextTick(callback, error));
    return {};
  };
  const promise = (name, options) => {
    const { family = 0, all = false } = settings(options);
    return usual(name, { family }) ? find(name, family, all).then((list) => (all ? list : list[0])) : stockPromise(name, options);
  };
  Object.defineProperty(lookup, util.promisify.custom, { value: promise });
  dns.lookup = lookup;
  dns.promises.lookup = promise;
} catch (error) {
  console.error(`TizenForge Firewall: ${error}`);
}
// The end of the part of TizenForge Firewall.
