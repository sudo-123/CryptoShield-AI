// Demo B: Legacy JavaScript crypto patterns
const crypto = require("node:crypto");

function legacySign(payload) {
  return crypto.createSign("RSA-SHA1").update(payload);
}

function legacyHash(input) {
  return crypto.createHash("md5").update(input).digest("hex");
}

module.exports = { legacySign, legacyHash };
