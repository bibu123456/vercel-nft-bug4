// Standard native-addon bootstrap line found in MANY real packages:
const binding = require('node-gyp-build')(__dirname);
module.exports = binding;
