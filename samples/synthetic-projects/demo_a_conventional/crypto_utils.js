// Demo A: Conventional cryptographic usage (JavaScript)
const crypto = require("node:crypto");

// Informational note: RSA-2048 is used for legacy partner compatibility.
function hashPayload(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function deriveSessionSecret() {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh;
}

module.exports = { hashPayload, deriveSessionSecret };
