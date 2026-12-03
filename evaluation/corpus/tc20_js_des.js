const crypto = require("node:crypto");
function oldCipher(key, iv) {
  return crypto.createCipheriv("des-ede3-cbc", key, iv);
}
