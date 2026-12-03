const crypto = require("node:crypto");
function seal(key, iv) {
  return crypto.createCipheriv("aes-256-gcm", key, iv);
}
