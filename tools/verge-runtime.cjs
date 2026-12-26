// Compare the blocks written by Verge's YAML serializer. Unknown shapes fail
// verification. Never print runtime YAML: it also contains node credentials.
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {createHash} = require("node:crypto");

function block(yaml, name) {
  const matches = [...yaml.matchAll(new RegExp("^" + name + ":[ \\t]*$", "gm"))];
  if (matches.length !== 1) throw new Error("Expected one runtime " + name + " block");
  const body = yaml.slice(matches[0].index + matches[0][0].length + 1);
  return body.split(/\n(?=[^\s#-])/)[0].trimEnd().split("\n");
}

function scalar(text) {
  if (text.startsWith('"')) return JSON.parse(text);
  if (text.startsWith("'") && text.endsWith("'")) return text.slice(1, -1).replace(/''/g, "'");
  return text;
}

// DNS has only scalars, string lists and one ordered policy map. Compare each
// field separately so serialization order of unrelated DNS settings is immaterial.
function dnsFields(lines) {
  const fields = new Map();
  let field;
  for (const line of lines) {
    const match = /^  ([a-z0-9-]+):(.*)$/.exec(line);
    if (match) {
      field = match[1];
      if (fields.has(field)) throw new Error("Duplicate DNS field: " + field);
      fields.set(field, match[2].trim() ? [scalar(match[2].trim())] : []);
    } else if (line.trim()) {
      if (!field) throw new Error("Unsupported DNS block");
      fields.get(field).push(line.trim());
    }
  }
  return fields;
}

function expectedLines(value) {
  if (Array.isArray(value)) return value.length ? value.map(v => "- " + v) : ["[]"];
  if (value && typeof value === "object") {
    if (!Object.keys(value).length) return ["{}"];
    return Object.entries(value).flatMap(([key, servers]) => [key + ":", ...expectedLines(servers)]);
  }
  return [String(value)];
}

function checkRuntime(script, yaml) {
  yaml = yaml.replace(/\r\n/g, "\n");
  const ctx = vm.createContext({});
  vm.runInContext(script, ctx, {timeout: 2000});
  const allowed = new Set(("mode mixed-port port socks-port allow-lan log-level ipv6 external-controller " +
    "secret unified-delay dns external-controller-cors external-controller-pipe geo-auto-update " +
    "geo-update-interval geodata-mode geox-url profile sniffer tun proxies proxy-providers proxy-groups rules").split(" "));
  const fields = new Map();
  for (const line of yaml.split("\n")) {
    if (!line || /^[\s#-]/.test(line)) continue;
    const key = /^([a-z0-9-]+):/.exec(line);
    if (!key || !allowed.has(key[1])) throw new Error("Unexpected runtime configuration field");
    if (fields.has(key[1])) throw new Error("Duplicate runtime field: " + key[1]);
    fields.set(key[1], line.slice(key[0].length).trim());
    if (key[1] === "proxy-providers" && !/^proxy-providers: *\{\} *$/.test(line))
      throw new Error("Unexpected provider configuration");
  }
  const lines = block(yaml, "rules");
  const rules = lines.map(l => {
    if (!/^\s*- /.test(l)) throw new Error("Unsupported Verge rule list");
    return scalar(l.replace(/^\s*- /, ""));
  });
  const candidates = [
    // A two-node fixture distinguishes older backups that generated automatic groups.
    ["daily", {proxies: [9, 10].map(port => ({
      name: "verification-" + port, type: "http", server: "127.0.0.1", port,
    }))}],
    ["empty", {}],
  ];
  for (const [mode, fixture] of candidates) {
    // Match the Verge script host, including its injected config identity.
    ctx.__verge_config__ = fixture;
    const expected = vm.runInContext('main(__verge_config__, "verification")', ctx, {timeout: 2000});
    if (JSON.stringify(expected.rules) !== JSON.stringify(rules)) continue;
    const actual = dnsFields(block(yaml, "dns"));
    for (const [key, value] of Object.entries(expected.dns)) {
      // serde_yaml uses an explicit key for long domain suffixes.
      const normalized = (actual.get(key) || []).flatMap(l => {
        if (l.startsWith("? ")) return [scalar(l.slice(2)) + ":"];
        if (l.startsWith(": - ")) return ["- " + scalar(l.slice(4))];
        if (l.startsWith("- ")) return ["- " + scalar(l.slice(2))];
        if (l.endsWith(":")) return [scalar(l.slice(0, -1)) + ":"];
        return [l];
      });
      if (JSON.stringify(normalized) !== JSON.stringify(expectedLines(value))) {
        throw new Error("Runtime DNS differs at " + key);
      }
      actual.delete(key);
    }
    if (actual.size) throw new Error("Unexpected DNS override: " + actual.keys().next().value);
    for (const key of ["geodata-mode", "geo-auto-update", "geo-update-interval"]) {
      if (fields.get(key) !== String(expected[key])) throw new Error("Runtime differs at " + key);
    }
    const urls = dnsFields(block(yaml, "geox-url"));
    for (const [key, url] of Object.entries(expected["geox-url"])) {
      const values = urls.get(key);
      if (values?.length !== 1 || values[0] !== url) throw new Error("Runtime Geo URL differs at " + key);
      urls.delete(key);
    }
    if (urls.size) throw new Error("Unexpected Geo URL");
    const legacyAuto = (expected["proxy-groups"] || []).some(g => g.type === "fallback");
    return {mode, rules, sources: expected["geox-url"], legacyAuto};
  }
  throw new Error("Runtime rules match neither the daily nor the empty-subscription policy");
}

// Informational count only. Never return node names or fields, and never fail on an unknown layout.
function countNodes(yaml) {
  try {
    const lines = block(yaml.replace(/\r\n/g, "\n"), "proxies");
    const start = /^ *- /.exec(lines[0])[0];
    let total = 0;
    const unverified = new Set();
    for (const line of lines) {
      if (line.startsWith(start)) total++;
      if (/^[ -]*skip-cert-verify: true$/.test(line)) unverified.add(total);
    }
    return {total, unverified: unverified.size};
  } catch {
    return null;
  }
}

// Only compare stale databases against the verified script's public URLs.
// Never send local bytes, follow redirects, write files or block activation on network failure.
async function checkGeo(file, url, offline, request = globalThis.fetch) {
  let stat;
  try {
    stat = fs.statSync(file);
  } catch {
    return "missing";
  }
  const limit = 64 * 1024 * 1024;
  if (!stat.isFile() || !stat.size || stat.size > limit) return "invalid";
  if (Date.now() - stat.mtimeMs <= 96 * 3600000) return "recent";
  if (offline) return "unchecked";
  try {
    const response = await request(url, {redirect: "error", signal: AbortSignal.timeout(15000)});
    if (response.status !== 200) {
      await response.body?.cancel();
      return "unverified";
    }
    const hash = createHash("sha256");
    let size = 0;
    for await (const chunk of response.body) {
      if (!chunk.length) continue;
      if (!size && chunk[0] !== 0x0a) return "unverified"; // DAT starts with a length-delimited entry.
      size += chunk.length;
      if (size > limit) return "unverified";
      hash.update(chunk);
    }
    if (size < 1024) return "unverified";
    const local = createHash("sha256").update(fs.readFileSync(file)).digest("hex");
    return local === hash.digest("hex") ? "current" : "different";
  } catch {
    return "unverified";
  }
}

async function main(scriptFile, runtimeFile, directory, option) {
  const yaml = fs.readFileSync(runtimeFile, "utf8");
  const result = checkRuntime(fs.readFileSync(scriptFile, "utf8"), yaml);
  result.nodes = countNodes(yaml);
  if (directory && result.mode === "daily") {
    result.geo = Object.fromEntries(await Promise.all(["geoip", "geosite"].map(async name => [
      name, await checkGeo(path.join(directory, name + ".dat"), result.sources[name], option === "--offline"),
    ])));
  }
  process.stdout.write(JSON.stringify(result));
}

module.exports = {checkRuntime, checkGeo, countNodes};
if (require.main === module) {
  main(...process.argv.slice(2)).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
