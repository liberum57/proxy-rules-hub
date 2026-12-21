// Compare the blocks written by Verge's YAML serializer. Unknown shapes fail
// verification. Never print runtime YAML: it also contains node credentials.
const fs = require("node:fs");
const vm = require("node:vm");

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
  const ctx = vm.createContext({});
  vm.runInContext(script, ctx, {timeout: 2000});
  const allowed = new Set(("mode mixed-port port socks-port allow-lan log-level ipv6 external-controller " +
    "secret unified-delay dns external-controller-cors external-controller-pipe geo-auto-update " +
    "geo-update-interval geodata-mode geox-url profile sniffer tun proxies proxy-providers proxy-groups rules").split(" "));
  for (const line of yaml.replace(/\r\n/g, "\n").split("\n")) {
    if (!line || /^[\s#-]/.test(line)) continue;
    const key = /^([a-z0-9-]+):/.exec(line);
    if (!key || !allowed.has(key[1])) throw new Error("Unexpected runtime configuration field");
    if (key[1] === "proxy-providers" && !/^proxy-providers: *\{\} *$/.test(line))
      throw new Error("Unexpected provider configuration");
  }
  const lines = block(yaml.replace(/\r\n/g, "\n"), "rules");
  const rules = lines.map(l => {
    if (!/^\s*- /.test(l)) throw new Error("Unsupported Verge rule list");
    return scalar(l.replace(/^\s*- /, ""));
  });
  const candidates = [
    ["daily", {proxies: [{name: "verification", type: "http", server: "127.0.0.1", port: 9}]}],
    ["empty", {}],
  ];
  for (const [mode, fixture] of candidates) {
    // Match the Verge script host, including its injected config identity.
    ctx.__verge_config__ = fixture;
    const expected = vm.runInContext('main(__verge_config__, "verification")', ctx, {timeout: 2000});
    if (JSON.stringify(expected.rules) !== JSON.stringify(rules)) continue;
    const actual = dnsFields(block(yaml.replace(/\r\n/g, "\n"), "dns"));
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
    return {mode, rules};
  }
  throw new Error("Runtime rules match neither the daily nor the empty-subscription policy");
}

module.exports = {checkRuntime};
if (require.main === module) {
  try {
    const [script, runtime] = process.argv.slice(2).map(p => fs.readFileSync(p, "utf8"));
    process.stdout.write(JSON.stringify(checkRuntime(script, runtime)));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
