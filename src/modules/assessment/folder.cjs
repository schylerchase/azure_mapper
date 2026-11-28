const fs = require('node:fs');
const path = require('node:path');
const {recognize} = require('./portable.cjs');
const {MAX_IPC_TEXT_BYTES} = require('../../../main-utils');

function readJsonFolder(folder) {
  const result = Object.create(null);
  let bytes = 0;
  for (const name of fs.readdirSync(folder)) {
    if (name === '_export-log.json' || !/\.json$/i.test(name)) continue;
    const file = path.join(folder,name);
    const stat = fs.statSync(file);
    if (!stat.isFile()) continue;
    bytes += stat.size;
    if (bytes > MAX_IPC_TEXT_BYTES) throw Error('Import folder exceeds 50 MB JSON limit');
    const text = fs.readFileSync(file,'utf8').replace(/^\uFEFF/,'');
    const key = name.replace(/\.json$/i,'');
    try {
      const value = JSON.parse(text);
      const item = recognize(name,value);
      result[key] = item ? JSON.stringify(item) : text;
    } catch (error) {
      if (error instanceof SyntaxError && name.toLowerCase() !== 'assessment-evidence.json') {
        throw new Error(name + ': invalid JSON', {cause:error});
      }
      const message=error instanceof SyntaxError ? 'invalid JSON' : error.message.slice(0,95);
      result[key]=JSON.stringify({format:'assessment-import-error',reason:name+': '+message});
    }
  }
  return result;
}
module.exports = {readJsonFolder};
