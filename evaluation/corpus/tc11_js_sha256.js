const crypto = require("node:crypto");
function hashData(x) {
  return crypto.createHash("sha256").update(x).digest("hex");
}
