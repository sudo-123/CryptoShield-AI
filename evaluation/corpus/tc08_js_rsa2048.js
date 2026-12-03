const crypto = require("node:crypto");
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
module.exports = { publicKey, privateKey };
