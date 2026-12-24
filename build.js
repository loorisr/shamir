// Génère autonome.html : la page entière en un seul fichier. Usage : node build.js
const { readFileSync, writeFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const { join } = require('node:path');

const read = name => readFileSync(join(__dirname, name), 'utf8');

function build() {
  const hashes = { script: [], style: [] };
  const inline = (tag, content) => {
    const text = `\n${content}`;
    hashes[tag].push(`'sha256-${createHash('sha256').update(text).digest('base64')}'`);
    return `<${tag}>${text}</${tag}>`;
  };
  // La licence Apache-2.0 doit accompagner la bibliothèque de Privy
  const license = `/*\n${read('vendor/shamir-secret-sharing.LICENSE')}\n*/\n`;
  return read('index.html')
    .replace('<link rel="stylesheet" href="style.css">', () => inline('style', read('style.css')))
    .replace(/<script src="(.+?)"><\/script>/g, (_, src) =>
      inline('script', (src === 'vendor/shamir-secret-sharing.js' ? license : '') + read(src)))
    // Cette page est déjà le fichier autonome, peut-être sous un autre nom : pas de lien vers elle-même
    .replace(/<a href="autonome.html".*?>(.*?)<\/a>/, 'une copie de cette page, $1')
    // La CSP n'autorise que ces blocs, par leur empreinte
    .replace("script-src 'self'; style-src 'self'", () =>
      `script-src ${hashes.script.join(' ')}; style-src ${hashes.style.join(' ')}`);
}

if (require.main === module) writeFileSync(join(__dirname, 'autonome.html'), build());
module.exports = { build };
