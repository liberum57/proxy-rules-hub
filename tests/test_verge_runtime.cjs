const assert = require("node:assert/strict");
const {checkRuntime} = require("../tools/verge-runtime.cjs");

// Small serde_yaml fixtures exercise both branches, policy order, duplicate
// fields, drift and long mapping keys without using a user's live profile.
const script = "function main(config) { return config.proxies ? " +
  JSON.stringify({rules: ["MATCH,PROXY", "MATCH,REJECT"], dns: {
    ipv6: false, nameserver: ["https://1.1.1.1/dns-query#PROXY"],
    "nameserver-policy": {"+.a.test": ["system"], "geosite:cn": ["DIRECT"]},
  }}) + " : " + JSON.stringify({rules: ["MATCH,REJECT"], dns: {
    ipv6: false, nameserver: ["rcode://success"], "nameserver-policy": {},
  }}) + "}";
const policies = "    ? +.a.test\n    : - system\n    geosite:cn:\n    - DIRECT";
const daily = "dns:\n  ipv6: false\n  nameserver:\n  - https://1.1.1.1/dns-query#PROXY\n" +
  "  nameserver-policy:\n" + policies + "\nrules:\n- MATCH,PROXY\n- MATCH,REJECT\n";
const empty = "rules:\n- MATCH,REJECT\ndns:\n  nameserver-policy: {}\n  ipv6: false\n" +
  "  nameserver:\n  - rcode://success\n";
assert.equal(checkRuntime(script, daily).mode, "daily");
assert.equal(checkRuntime(script, empty.replaceAll("\n", "\r\n")).mode, "empty");
for (const drift of [
  "tls: {}\n" + daily,
  "external-ui: enabled\n" + daily,
  "proxy-providers:\n  test: {}\n" + daily,
  daily.replace("#PROXY", "#DIRECT"),
  daily.replace(policies, "    geosite:cn:\n    - DIRECT\n    +.a.test:\n    - system"),
  daily.replace("  ipv6:", "  ipv6: true\n  ipv6:"),
  daily.replace("  ipv6:", "  fallback:\n  - system\n  ipv6:"),
  daily.replace("- MATCH,PROXY", "- MATCH,DIRECT"),
  empty.replace("rcode://success", "system"),
]) assert.throws(() => checkRuntime(script, drift));
