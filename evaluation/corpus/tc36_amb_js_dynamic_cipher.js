const crypto = require("node:crypto");
function dynamicCipher(algoName, key, iv) {
  return crypto.createCipheriv(algoName, key, iv);
}
