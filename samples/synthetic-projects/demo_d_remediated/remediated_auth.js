// Demo D: Remediated JavaScript crypto patterns
const crypto = require("node:crypto");

function secureHash(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

module.exports = { secureHash };
