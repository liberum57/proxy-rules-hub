const assert = require("node:assert/strict");
const {checkRuntime, checkGeo, countNodes} = require("../tools/verge-runtime.cjs");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

// Small serde_yaml fixtures exercise both branches, policy order, duplicate
// fields, drift and long mapping keys without using a user's live profile.
const script = "function main(config) { return Object.assign({" +
  "'geodata-mode':true,'geo-auto-update':!!config.proxies,'geo-update-interval':24," +
  "'geox-url':{geoip:'https://geo.invalid/geoip.dat'}}, config.proxies ? " +
  JSON.stringify({rules: ["MATCH,PROXY", "MATCH,REJECT"], dns: {
    ipv6: false, nameserver: ["https://1.1.1.1/dns-query#PROXY"],
    "nameserver-policy": {"+.a.test": ["system"], "geosite:cn": ["DIRECT"]},
  }}) + " : " + JSON.stringify({rules: ["MATCH,REJECT"], dns: {
    ipv6: false, nameserver: ["rcode://success"], "nameserver-policy": {},
  }}) + ")}";
const geo = "geodata-mode: true\ngeo-auto-update: true\ngeo-update-interval: 24\n" +
  "geox-url:\n  geoip: https://geo.invalid/geoip.dat\n";
const policies = "    ? +.a.test\n    : - system\n    geosite:cn:\n    - DIRECT";
const daily = geo + "dns:\n  ipv6: false\n  nameserver:\n  - https://1.1.1.1/dns-query#PROXY\n" +
  "  nameserver-policy:\n" + policies + "\nrules:\n- MATCH,PROXY\n- MATCH,REJECT\n";
const empty = geo.replace("update: true", "update: false") +
  "rules:\n- MATCH,REJECT\ndns:\n  nameserver-policy: {}\n  ipv6: false\n" +
  "  nameserver:\n  - rcode://success\n";
assert.equal(checkRuntime(script, daily).mode, "daily");
assert.equal(checkRuntime(script, daily).legacyAuto, false);
const backup = script.replace("return Object.assign({",
  "return Object.assign({'proxy-groups':config.proxies?.length > 1 ? [{type:'fallback'}] : [],");
assert.equal(checkRuntime(backup, daily).legacyAuto, true);
assert.equal(checkRuntime(script, empty.replaceAll("\n", "\r\n")).mode, "empty");
for (const drift of [
  "tls: {}\n" + daily,
  "external-ui: enabled\n" + daily,
  "proxy-providers:\n  test: {}\n" + daily,
  "geo-auto-update: true\n" + daily,
  daily.replace("geo.invalid", "other.invalid"),
  daily.replace("  geoip:", "  geosite: unexpected\n  geoip:"),
  daily.replace("interval: 24", "interval: 72"),
  daily.replace("geodata-mode: true", "geodata-mode: false"),
  daily.replace("#PROXY", "#DIRECT"),
  daily.replace(policies, "    geosite:cn:\n    - DIRECT\n    +.a.test:\n    - system"),
  daily.replace("  ipv6:", "  ipv6: true\n  ipv6:"),
  daily.replace("  ipv6:", "  fallback:\n  - system\n  ipv6:"),
  daily.replace("- MATCH,PROXY", "- MATCH,DIRECT"),
  empty.replace("rcode://success", "system"),
]) assert.throws(() => checkRuntime(script, drift));

const nodes = "proxies:\n- name: a\n  skip-cert-verify: true\n  alpn:\n  - h3\n  plugin-opts:\n    skip-cert-verify: true\n" +
  "- skip-cert-verify: true\n  name: b\n- name: c\n  skip-cert-verify: false\n- name: d\nrules:\n- MATCH,PROXY\n";
assert.deepEqual(countNodes(nodes), {total: 4, unverified: 2});
assert.deepEqual(countNodes(nodes.replace(/^(?=[ -])/gm, "  ").replaceAll("\n", "\r\n")), {total: 4, unverified: 2});
assert.equal(countNodes("proxies: []\n"), null);

async function testGeo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "verge-check-"));
  const file = path.join(dir, "geoip.dat");
  const url = "https://geo.invalid/geoip.dat";
  const data = Buffer.alloc(2048, 10);
  const verify = (response, offline = false) => checkGeo(file, url, offline, response);
  let calls = 0;
  const remote = async () => { calls++; return {status: 200, body: [data.subarray(0, 1), data.subarray(1)]}; };
  try {
    assert.equal(await verify(remote), "missing");
    fs.writeFileSync(file, Buffer.alloc(0));
    assert.equal(await verify(remote), "invalid");
    fs.writeFileSync(file, data);
    assert.equal(await verify(remote), "recent");
    fs.utimesSync(file, 0, 0);
    assert.equal(await verify(remote, true), "unchecked");
    assert.equal(calls, 0);
    assert.equal(await verify(remote), "current");
    const changed = Buffer.from(data);
    changed[100]++;
    assert.equal(await verify(async () => ({status: 200, body: [changed]})), "different");
    assert.equal(await verify(async () => ({status: 200, body: [Buffer.alloc(2048, 60)]})), "unverified");
    assert.equal(await verify(async () => ({status: 403})), "unverified");
    assert.equal(await verify(async () => { throw Error("offline"); }), "unverified");
    assert.deepEqual(fs.readFileSync(file), data);
  } finally {
    fs.unlinkSync(file);
    fs.rmdirSync(dir);
  }
}
testGeo().catch(error => { console.error(error); process.exitCode = 1; });
