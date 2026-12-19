// Partage de secret de Shamir. Le secret est chiffré en AES-256-GCM avec une clé
// aléatoire à usage unique, et c'est cette clé qui est partagée sur GF(2^8).
// Une part : shamir1.<seuil>.<numéro>.<base64url(morceau de clé (32 octets) || texte chiffré)>

const KEY_LEN = 32;
const IV = new Uint8Array(12); // IV nul sans danger : chaque clé ne chiffre qu'un seul message

// Multiplication dans GF(2^8) modulo x^8+x^4+x^3+x+1, sans branche ni table dépendant du secret
function mul(a, b) {
  let r = 0;
  for (let i = 0; i < 8; i++) {
    r ^= a & -(b & 1);
    a = (a << 1) ^ (0x11b & -(a >> 7));
    b >>= 1;
  }
  return r;
}

// a^254 = a^-1
function inv(a) {
  let r = 1;
  for (let i = 0; i < 254; i++) r = mul(r, a);
  return r;
}

function toBase64url(bytes) {
  return btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function fromBase64url(text) {
  return Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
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

  // coeffs[0] est la clé ; les autres lignes sont les coefficients aléatoires des polynômes
  const coeffs = Array.from({ length: k }, () => crypto.getRandomValues(new Uint8Array(KEY_LEN)));
  const key = await crypto.subtle.importKey('raw', coeffs[0], 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: IV }, key, padded));

  return Array.from({ length: n }, (_, i) => {
    const x = i + 1;
    const body = new Uint8Array(KEY_LEN + sealed.length);
    for (let j = 0; j < KEY_LEN; j++)
      body[j] = coeffs.reduceRight((y, c) => mul(y, x) ^ c[j], 0);
    body.set(sealed, KEY_LEN);
    return `shamir1.${k}.${x}.${toBase64url(body)}`;
  });
}

function parse(share) {
  const match = /^shamir1\.(\d{1,3})\.(\d{1,3})\.([\w-]+)$/.exec(share);
  try {
    const [k, x, body] = [Number(match[1]), Number(match[2]), fromBase64url(match[3])];
    if (k < 2 || k > 255 || x < 1 || x > 255 || body.length <= KEY_LEN) throw 0;
    return { k, x, y: body.subarray(0, KEY_LEN), sealed: body.subarray(KEY_LEN) };
  } catch {
    throw new Error(`Part illisible : « ${share.slice(0, 24)}… »`);
  }
}

// `text` : les parts séparées par des espaces ou des retours à la ligne
async function combine(text) {
  const shares = [...new Set(text.split(/\s+/).filter(Boolean))].map(parse);
  if (!shares.length) throw new Error('Aucune part fournie.');
  const { k, sealed } = shares[0];
  if (shares.some(s => s.k !== k || String(s.sealed) !== String(sealed)))
    throw new Error('Ces parts ne viennent pas toutes du même partage, ou l’une est abîmée.');
  if (new Set(shares.map(s => s.x)).size < shares.length)
    throw new Error('Deux parts différentes portent le même numéro : l’une est abîmée.');
  if (shares.length < k)
    throw new Error(`Il manque ${k - shares.length} part(s) : ${shares.length} fournie(s), ${k} nécessaires.`);

  // Interpolation de Lagrange en x = 0
  const rawKey = new Uint8Array(KEY_LEN);
  for (const a of shares) {
    let num = 1, den = 1;
    for (const b of shares) if (b !== a) {
      num = mul(num, b.x);
      den = mul(den, a.x ^ b.x);
    }
    const weight = mul(num, inv(den));
    for (let j = 0; j < KEY_LEN; j++) rawKey[j] ^= mul(a.y[j], weight);
  }

  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
  let padded;
  try {
    padded = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: IV }, key, sealed));
  } catch {
    throw new Error('Déchiffrement impossible : au moins une part est abîmée.');
  }
  // ignoreBOM : conserve un éventuel U+FEFF en tête du secret
  return new TextDecoder('utf-8', { ignoreBOM: true }).decode(padded.subarray(0, padded.lastIndexOf(0x80)));
}

if (typeof module === 'object') module.exports = { mul, inv, split, combine };
