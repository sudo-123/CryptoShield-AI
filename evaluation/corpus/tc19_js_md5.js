const crypto = require("node:crypto");
function weakHash(x) {
  return crypto.createHash("md5").update(x).digest("hex");
}
