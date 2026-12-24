// Le secret est chiffré en AES-256-GCM avec une clé aléatoire à usage unique, et c'est cette clé
// qui est partagée par la bibliothèque auditée de Privy. GCM détecte toute part fausse ou abîmée,
// ce que la bibliothèque ne fait pas.
// Une part : shamir1.<seuil>.<numéro>.<base64url(morceau de clé (32 octets) || texte chiffré)>.<somme de contrôle>

const sss = typeof module === 'object' ? require('./vendor/shamir-secret-sharing.js') : shamirSecretSharing;
const KEY_LEN = 32;
const IV = new Uint8Array(12); // IV nul sans danger : chaque clé ne chiffre qu'un seul message

function toBase64url(bytes) {
  return btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function fromBase64url(text) {
  return Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
}

// 36 premiers bits du SHA-256 de la part. Désigne une part mal recopiée ; seul GCM garantit le secret.
async function checksum(part) {
  return toBase64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(part)))).slice(0, 6);
}

async function split(secret, n, k) {
  if (!Number.isInteger(n) || !Number.isInteger(k) || k < 2 || k > n || n > 255)
    throw new Error('Il faut 2 ≤ parts nécessaires ≤ nombre total de parts ≤ 255.');
  if (!secret) throw new Error('Le secret est vide.');

  // Bourrage (0x80 puis des zéros) par blocs de 64 octets, pour ne pas révéler la longueur exacte
  const text = new TextEncoder().encode(secret);
  const padded = new Uint8Array(Math.ceil((text.length + 1) / 64) * 64);
  padded.set(text);
  padded[text.length] = 0x80;

  const rawKey = crypto.getRandomValues(new Uint8Array(KEY_LEN));
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: IV }, key, padded));

  // La bibliothèque place le numéro de la part (aléatoire, de 1 à 255) dans le dernier octet
  const shares = await Promise.all((await sss.split(rawKey, n, k)).map(async keyShare => {
    const body = new Uint8Array(KEY_LEN + sealed.length);
    body.set(keyShare.subarray(0, KEY_LEN));
    body.set(sealed, KEY_LEN);
    const part = `shamir1.${k}.${keyShare[KEY_LEN]}.${toBase64url(body)}`;
    return `${part}.${await checksum(part)}`;
  }));

  // Relit toutes les parts avant de les montrer (échoue aussi si le secret contient de l'Unicode invalide)
  const check = await combine(shares.join('\n'));
  if (check.secret !== secret || check.rejected.length)
    throw new Error('Vérification échouée, aucune part n’a été créée : le secret contient peut-être un caractère invalide.');
  return shares;
}

// Format à recopier à la main : base32 de Crockford, sans I, L, O ni U
const BASE32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function toBase32(bytes) {
  const bits = Array.from(bytes, b => b.toString(2).padStart(8, '0')).join('');
  return bits.match(/.{1,5}/g).map(five => BASE32[parseInt(five.padEnd(5, '0'), 2)]).join('');
}

function fromBase32(digits) {
  const bits = Array.from(digits, c => BASE32.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Uint8Array.from(bits.match(/.{8}/g) ?? [], byte => parseInt(byte, 2));
}

// Deux caractères par ligne. Ils dépendent aussi du titre et du numéro de la ligne.
async function lineCheck(k, x, total, line, digits) {
  const text = new TextEncoder().encode(`shamir1.${k}.${x}.${total}.${line}.${digits}`);
  return toBase32(new Uint8Array(await crypto.subtle.digest('SHA-256', text)).subarray(0, 2)).slice(0, 2);
}

async function toManual(share) {
  const [, k, x, encoded] = share.split('.');
  const rows = toBase32(fromBase64url(encoded)).match(/.{1,20}/g);
  const lines = await Promise.all(rows.map(async (digits, i) =>
    `${String(i + 1).padStart(2)} ${digits.match(/.{1,4}/g).join(' ').padEnd(24)}  ${await lineCheck(k, x, rows.length, i + 1, digits)}`));
  return [`Part ${x} : ${rows.length} lignes, seuil ${k}`, ...lines].join('\n');
}

// Lit les parts recopiées à la main : chaque titre est suivi de ses lignes, dans n'importe quel ordre
async function parseManual(text) {
  const shares = [];
  const blocks = text.split(/^(?=\W*part\s+(?:n°\s*)?\d)/im);
  for (const block of blocks) {
    const title = /^\W*part\s+(?:n°\s*)?(\d{1,3})[^\d\n]+(\d{1,5})[^\d\n]+(\d{1,3})[^\d\n]*$/im.exec(block);
    if (!title) continue;
    const [x, total, k] = title.slice(1).map(Number);
    const rows = new Map();
    for (const [, number, content] of block.matchAll(/^(\d{1,5})[ \t.:)-]+([a-z\d \t.-]+)$/gim)) {
      const line = Number(number);
      if (line < 1 || line > total || rows.get(line)?.valid) continue;
      const chars = content.replace(/[^a-z\d]/gi, '').toUpperCase().replaceAll('O', '0').replaceAll('U', 'V').replace(/[IL]/g, '1');
      const digits = chars.slice(0, -2);
      rows.set(line, { digits, valid: chars.slice(-2) === await lineCheck(k, x, total, line, digits) });
    }
    if (!rows.size) continue;
    const wrong = [];
    let digits = '';
    for (let line = 1; line <= total; line++) {
      if (!rows.get(line)?.valid) wrong.push(line);
      digits += rows.get(line)?.digits ?? '';
    }
    shares.push({
      k, x, encoded: toBase64url(fromBase32(digits)), suspect: wrong.length > 0,
      label: x + (wrong.length === total ? ' (vérifiez surtout son titre)' : wrong.length ? ` (ligne(s) ${wrong.join(', ')})` : ''),
    });
  }
  return shares;
}

// Retrouve les parts dans un texte collé : message entier, lignes coupées ou citées (« > »)…
// Une part s'arrête à une ligne vide ou à une ligne de texte ordinaire.
async function parse(text) {
  const clean = text
    .replace(/[\r\u00ad\u200b-\u200f\u2060\ufeff]/g, '')
    .replace(/^[ \t\u00a0>]+|[ \t\u00a0,;]+$/gm, '');
  const joined = clean.replace(/\n(?!shamir1\.)(?=[\w.-]+$)/gm, ''); // recolle les lignes coupées
  const matches = joined.matchAll(/shamir1\.(\d{1,3})\.(\d{1,3})\.([\w-]+)(?:\.([\w-]+))?/g);
  const found = await Promise.all(Array.from(matches, async ([, k, x, encoded, sum]) => ({
    k: Number(k), x: Number(x), encoded, label: String(Number(x)),
    // les premières parts créées n'ont pas de somme de contrôle
    suspect: sum !== undefined && sum !== await checksum(`shamir1.${Number(k)}.${Number(x)}.${encoded}`),
  })));

  // Une même part fournie plusieurs fois ne compte qu'une fois, de préférence sans erreur de contrôle
  const unique = new Map();
  for (const share of [...found, ...await parseManual(clean)]) {
    const id = `${share.k}.${share.x}.${share.encoded}`;
    if (unique.get(id)?.suspect ?? true) unique.set(id, share);
  }
  return Array.from(unique.values(), ({ encoded, ...share }) => {
    let body = new Uint8Array();
    try { body = fromBase64url(encoded); } catch {} // base64 invalide : part abîmée
    return {
      ...share, y: body.subarray(0, KEY_LEN), sealed: body.subarray(KEY_LEN),
      // texte chiffré = blocs de 64 octets + tag GCM de 16 octets
      intact: share.k >= 2 && share.k <= 255 && share.x >= 1 && share.x <= 255
        && body.length > KEY_LEN + 16 && (body.length - KEY_LEN - 16) % 64 === 0,
    };
  });
}

// Toutes les listes obtenues en retirant `count` éléments
function* without(list, count, from = 0) {
  if (!count) yield list;
  else for (let i = from; i <= list.length - count; i++) yield* without(list.filter((_, j) => j !== i), count - 1, i);
}

const countNumbers = shares => new Set(shares.map(s => s.x)).size;

// Proportion d'octets communs à deux textes chiffrés : proche de 1 pour deux parts d'un même partage,
// même mal recopiées, et de 1/256 sinon
function similarity(a, b) {
  return a.filter((byte, i) => byte === b[i]).length / Math.max(a.length, b.length);
}

// Range ensemble les parts d'un même partage. La somme de contrôle ne peut pas servir ici : pour faire
// passer ses fausses parts pour des parts abîmées, un tricheur n'aurait qu'à la fausser.
function sharings(shares) {
  const lots = [];
  for (const share of shares) {
    const lot = lots.find(([first]) => similarity(first.sealed, share.sealed) >= 0.5);
    if (lot) lot.push(share);
    else lots.push([share]);
  }
  return lots;
}

// Renvoie le secret, ou null si ces parts ne permettent pas de le déchiffrer
async function decrypt(shares) {
  if (countNumbers(shares) < shares.length) return null;
  const rawKey = await sss.combine(shares.map(s => Uint8Array.from([...s.y, s.x])));
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
  try {
    const padded = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: IV }, key, shares[0].sealed));
    // ignoreBOM : conserve un éventuel U+FEFF en tête du secret
    return new TextDecoder('utf-8', { ignoreBOM: true }).decode(padded.subarray(0, padded.lastIndexOf(0x80)));
  } catch {
    return null;
  }
}

// Renvoie { secret, rejected }, où `rejected` liste les numéros des parts écartées
async function combine(text) {
  const shares = await parse(text);
  if (!shares.length) throw new Error('Aucune part reconnue : une part commence par « shamir1. » ou, recopiée, par « Part ».');

  // Ne choisit jamais entre plusieurs partages : le détenteur d'une seule part pourrait en fournir
  // d'autres, créées par lui, pour faire afficher un faux secret
  const intact = shares.filter(s => s.intact);
  const lots = sharings(intact);
  if (lots.length > 1)
    throw new Error('Ces parts ne viennent pas toutes du même partage, ou l’une est très abîmée. Celles qui vont ensemble : '
      + `${lots.map(lot => `n° ${lot.map(s => s.x).join(', ')}`).join(' ; ')}. Vérifiez auprès de chaque personne avant de continuer.`);

  // Le plus grand groupe de parts au texte chiffré identique
  const groups = new Map();
  for (const share of intact) {
    const id = `${share.k}.${share.sealed}`;
    groups.set(id, [...groups.get(id) ?? [], share]);
  }
  const group = Array.from(groups.values()).sort((a, b) => b.length - a.length)[0] ?? [];
  const damaged = shares.filter(s => !s.intact || s.suspect).map(s => s.label);
  const found = countNumbers(group);
  if (!found || found < group[0].k) {
    if (damaged.length) throw new Error(`Part abîmée ou incomplète : n° ${damaged.join(', ')}.`);
    if (groups.size > 1) throw new Error('L’une de ces parts est abîmée.');
    throw new Error(`Il manque ${group[0].k - found} part(s) : ${found} fournie(s), ${group[0].k} nécessaires.`);
  }

  // Essaie toutes les parts, puis en retire une, deux… jusqu'à ce que GCM valide le résultat.
  // Les parts suspectes ne servent qu'en dernier recours : l'erreur peut être dans la somme elle-même.
  // shortcut: recherche limitée à 5 s, à revoir si beaucoup de parts abîmées doivent être tolérées
  const deadline = Date.now() + 5000;
  for (const pool of [group.filter(s => !s.suspect), group]) {
    for (let dropped = 0; pool.length - dropped >= group[0].k; dropped++) {
      for (const kept of without(pool, dropped)) {
        const secret = await decrypt(kept);
        if (secret !== null)
          return { secret, rejected: shares.filter(s => !kept.includes(s)).map(s => s.x) };
        if (Date.now() > deadline) throw new Error('Déchiffrement impossible : trop de parts abîmées. Essayez avec moins de parts.');
      }
    }
  }
  throw new Error('Déchiffrement impossible : ' + (damaged.length
    ? `part(s) abîmée(s) n° ${damaged.join(', ')}. Vérifiez la recopie ou ajoutez d’autres parts.`
    : 'au moins une part est abîmée. Ajoutez-en d’autres si vous en avez.'));
}

if (typeof module === 'object') module.exports = { split, combine, toManual };
