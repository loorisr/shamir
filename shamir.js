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

// Retrouve les parts dans un texte collé : message entier, lignes coupées ou citées (« > »)…
// Une part s'arrête à une ligne vide ou à une ligne de texte ordinaire.
async function parse(text) {
  const clean = text
    .replace(/[\r\u00ad\u200b-\u200f\u2060\ufeff]/g, '')
    .replace(/^[ \t\u00a0>]+|[ \t\u00a0,;]+$/gm, '')
    .replace(/\n(?!shamir1\.)(?=[\w.-]+$)/gm, ''); // recolle les lignes coupées
  const matches = clean.matchAll(/shamir1\.(\d{1,3})\.(\d{1,3})\.([\w-]+)(?:\.([\w-]+))?/g);
  const unique = new Set(Array.from(matches, m => `${+m[1]}.${+m[2]}.${m[3]}.${m[4] ?? ''}`));
  return Promise.all(Array.from(unique, async share => {
    const [k, x, encoded, sum] = share.split('.');
    let body = new Uint8Array();
    try { body = fromBase64url(encoded); } catch {} // base64 invalide : part abîmée
    return {
      k: Number(k), x: Number(x), y: body.subarray(0, KEY_LEN), sealed: body.subarray(KEY_LEN),
      // texte chiffré = blocs de 64 octets + tag GCM de 16 octets
      intact: k >= 2 && k <= 255 && x >= 1 && x <= 255
        && body.length > KEY_LEN + 16 && (body.length - KEY_LEN - 16) % 64 === 0,
      // les premières parts créées n'ont pas de somme de contrôle
      suspect: sum !== '' && sum !== await checksum(`shamir1.${k}.${x}.${encoded}`),
    };
  }));
}

// Toutes les listes obtenues en retirant `count` éléments
function* without(list, count, from = 0) {
  if (!count) yield list;
  else for (let i = from; i <= list.length - count; i++) yield* without(list.toSpliced(i, 1), count - 1, i);
}

const countNumbers = shares => new Set(shares.map(s => s.x)).size;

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
  if (!shares.length) throw new Error('Aucune part reconnue : une part commence par « shamir1. ».');

  // Le plus grand groupe de parts issues d'un même partage
  const groups = Object.values(Object.groupBy(shares.filter(s => s.intact), s => `${s.k}.${s.sealed}`))
    .sort((a, b) => b.length - a.length);
  const group = groups[0] ?? [];
  const damaged = shares.filter(s => !s.intact || s.suspect).map(s => s.x);
  const found = countNumbers(group);
  if (!found || found < group[0].k) {
    if (damaged.length) throw new Error(`Part abîmée ou incomplète : n° ${damaged.join(', ')}.`);
    if (groups.length > 1) throw new Error('Ces parts ne viennent pas toutes du même partage, ou l’une est abîmée.');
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

if (typeof module === 'object') module.exports = { split, combine };
