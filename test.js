const test = require('node:test');
const assert = require('node:assert/strict');
const { split, combine, toManual } = require('./shamir.js');
const qrcode = require('./vendor/qrcode-generator.js');
const { readFileSync, writeFileSync, mkdtempSync, rmSync } = require('node:fs');
const { spawnSync } = require('node:child_process');
const { tmpdir } = require('node:os');
const { build } = require('./build.js');

const recover = async text => (await combine(text)).secret;
// Change un caractère d'une part : champ 3 = corps (0 à 41 : morceau de clé ; ensuite : texte chiffré), 4 = somme de contrôle
const damage = (share, i, field = 3) => {
  const parts = share.split('.');
  parts[field] = parts[field].slice(0, i) + (parts[field][i] === 'A' ? 'B' : 'A') + parts[field].slice(i + 1);
  return parts.join('.');
};
const withoutChecksum = share => share.slice(0, share.lastIndexOf('.'));
const number = share => Number(share.split('.')[2]);

// Parts 5, 1 et 3 d'un partage 3 sur 5 créé par la toute première version
const fixed = [
  'shamir1.3.5.nv3IaoBSlVgGbzEKOOhlXZKlX5Uu9ztfwvbiuRVyKroFZTFYcZB-XGZfnHTln23REKxyCdWe32TBr1blr6eZvilhCSlmLYR1TcfLX8Cz2dp1hgSFNvDrfctKRgC79n4W6G-y_5NVAWZ_7Qur_I8BjA',
  'shamir1.3.1.0_fK0Sc6BdxNhrj0nR1AwCVVQ5JxQDVAeXm1alWmspMFZTFYcZB-XGZfnHTln23REKxyCdWe32TBr1blr6eZvilhCSlmLYR1TcfLX8Cz2dp1hgSFNvDrfctKRgC79n4W6G-y_5NVAWZ_7Qur_I8BjA',
  'shamir1.3.3.PYvk03hcdbmYcdHR_5y7Eg7loXWXvV7tRwc0PgwTJ-wFZTFYcZB-XGZfnHTln23REKxyCdWe32TBr1blr6eZvilhCSlmLYR1TcfLX8Cz2dp1hgSFNvDrfctKRgC79n4W6G-y_5NVAWZ_7Qur_I8BjA',
];

test('les parts créées avant le passage à la bibliothèque de Privy restent lisibles', async () => {
  assert.equal(await recover(fixed.join('\n')), 'créé avant Privy 🔑');
});

test('tout groupe de parts ≥ seuil redonne le secret, les autres échouent', async () => {
  const secret = 'clé très secrète 🔑\nligne 2';
  const shares = await split(secret, 5, 3);
  for (let mask = 1; mask < 32; mask++) {
    const group = shares.filter((_, i) => mask & (1 << i));
    if (group.length >= 3) assert.equal(await recover(group.reverse().join('\n')), secret);
    else {
      await assert.rejects(combine(group.join('\n')), /manque/);
      // même en falsifiant le seuil inscrit dans les parts
      if (group.length === 2)
        await assert.rejects(combine(group.join('\n').replaceAll('shamir1.3.', 'shamir1.2.')), /Déchiffrement/);
    }
  }
});

test('cas limites : 255 parts, longueurs autour du bourrage, octets 0x80, BOM', async () => {
  const all = await split('x', 255, 255);
  assert.equal(await recover(all.join(' ')), 'x');
  for (const s of ['a'.repeat(63), 'a'.repeat(64), '\u0080\0\0', '\uFEFFa', 'é'.repeat(100000)])
    assert.equal(await recover((await split(s, 2, 2)).join('\n')), s);
});

test('la longueur du secret est masquée', async () => {
  const [[a], [b]] = [await split('a', 2, 2), await split('a'.repeat(63), 2, 2)];
  assert.equal(a.split('.')[3].length, b.split('.')[3].length); // sans le numéro, de 1 à 3 chiffres
});

test('entrées invalides', async () => {
  for (const [n, k] of [[3, 1], [2, 3], [256, 2], [2.5, 2], [NaN, 2]])
    await assert.rejects(split('x', n, k), /Il faut/);
  await assert.rejects(split('', 3, 2), /vide/);
  await assert.rejects(split('a\ud800b', 3, 2), /Vérification échouée/);
  const [a, b] = await split('x', 3, 2);
  const [, other] = await split('x', 3, 2);
  await assert.rejects(combine(''), /Aucune/);
  await assert.rejects(combine('bonjour'), /Aucune/);
  await assert.rejects(combine(`${a}\n${a}`), /manque 1/);
  await assert.rejects(combine(`${a}\n${other}`), /même partage/);
  await assert.rejects(combine(`${a}\n${b.slice(0, -10)}`), /abîmée ou incomplète/);
  await assert.rejects(combine(`${a}\n${damage(b, 0)}`), /Déchiffrement/);
});

test('les parts sont retrouvées dans un texte mis en forme', async () => {
  const parts = (await split('secret', 5, 3)).slice(0, 3);
  const wrap = s => s.replace(/.{76}/g, '$&\n');
  for (const text of [
    parts.map(wrap).join('\n'),
    parts.map(wrap).join('\r\n\r\n').replaceAll('\n', '\r\n'),
    parts.map(s => wrap(s).replace(/^/gm, '> > ')).join('\n> >\n'),
    parts.join(', '),
    parts.join(',\n'),
    parts.map(s => s + '\u200b').join('\n'),
    parts.map(s => `Bonjour,\nvoici ta part : ${wrap(s)}\n\nCordialement\n`).join(''),
    parts.map(s => `Partage de secret : part\n\n${s}\n`).join(''),
  ]) assert.deepEqual(await combine(text), { secret: 'secret', rejected: [] }, text);
  for (let width = 10; width < 180; width++) {
    const text = parts.map(s => s.replace(new RegExp(`.{${width}}`, 'g'), '$&\n')).join('\n');
    assert.deepEqual(await combine(text), { secret: 'secret', rejected: [] }, `largeur ${width}`);
  }
});

test('les parts abîmées sont écartées s’il en reste assez', async () => {
  const p = await split('secret', 7, 3);
  const bad = [damage(p[0], 5), damage(p[1], 100), p[2].slice(0, -10), damage(p[3], 20)];
  assert.deepEqual(await combine([...bad, ...p.slice(4)].join('\n')),
    { secret: 'secret', rejected: p.slice(0, 4).map(number) });
  // texte chiffré très abîmé, mais encore reconnaissable
  const typos = [45, 58, 71, 84, 97, 110, 123, 136, 140, 148].reduce((share, i) => damage(share, i), p[0]);
  assert.deepEqual(await combine([typos, ...p.slice(4)].join('\n')), { secret: 'secret', rejected: [number(p[0])] });
  // même numéro, contenu différent
  assert.deepEqual(await combine([damage(p[4], 0), ...p.slice(4)].join('\n')), { secret: 'secret', rejected: [number(p[4])] });
  // une de trop abîmée
  await assert.rejects(combine([...bad, ...p.slice(5)].join('\n')), /abîmée/);
});

test('des parts étrangères ne font jamais afficher un autre secret', async () => {
  const real = await split('vrai secret', 4, 2);
  const fake = await split('faux secret', 4, 2);
  const wrongSum = s => damage(s, 0, 4); // pour se faire passer pour une part abîmée
  for (const [reals, fakes] of [[1, 1], [1, 2], [2, 1], [2, 2], [2, 3], [3, 2]]) {
    const a = real.slice(0, reals), b = fake.slice(0, fakes);
    for (const other of [b, b.map(wrongSum), b.map(withoutChecksum), await Promise.all(b.map(toManual))])
      for (const list of [[...a, ...other], [...other, ...a]])
        await assert.rejects(combine(list.join('\n')), error => /même partage/.test(error.message)
          && error.message.includes(`n° ${a.map(number).join(', ')}`) && error.message.includes(`n° ${b.map(number).join(', ')}`));
  }
  // secrets de longueurs différentes, ou plus de deux partages
  await assert.rejects(combine([real[0], ...(await split('a'.repeat(500), 2, 2))].join('\n')), /même partage/);
  await assert.rejects(combine([real[0], fake[0], (await split('x', 2, 2))[0]].join('\n')), /même partage/);
  // bon texte chiffré mais morceau de clé falsifié : aucun secret, sauf s'il reste assez de vraies parts
  const { createHash } = require('node:crypto');
  const [, k, x, body] = real[1].split('.');
  const forged = `shamir1.${k}.${x}.${'A'.repeat(42)}${body.slice(42)}`;
  const signed = `${forged}.${createHash('sha256').update(forged).digest('base64url').slice(0, 6)}`;
  await assert.rejects(combine([real[0], signed].join('\n')), /Déchiffrement/);
  assert.deepEqual(await combine([real[0], signed, real[2]].join('\n')), { secret: 'vrai secret', rejected: [number(real[1])] });
});

test('fonctionne sans les fonctions JavaScript apparues en 2023', async t => {
  const { groupBy } = Object, { toSpliced } = Array.prototype;
  t.after(() => { Object.groupBy = groupBy; Array.prototype.toSpliced = toSpliced; });
  delete Object.groupBy;
  delete Array.prototype.toSpliced;
  const [a, b, c] = await split('secret', 3, 2);
  assert.deepEqual(await combine([damage(a, 0), b, c].join('\n')), { secret: 'secret', rejected: [number(a)] });
});

test('le fichier d’une part se colle en entier et ne propose pas de coller les parts en ligne', async () => {
  const code = readFileSync(`${__dirname}/app.js`, 'utf8').match(/^function shareFile[\s\S]*?^}$/m)[0];
  const shareFile = new Function(`${code} return shareFile;`)();
  const files = (await split('secret', 3, 2)).map(share => shareFile(share, 2, number(share)));
  assert.deepEqual(await combine(files.join('\n')), { secret: 'secret', rejected: [] });
  assert.match(files[0], /autonome\.html/);
  assert.doesNotMatch(files[0], /github\.io/);
});

test('la somme de contrôle désigne la part abîmée sans jamais bloquer une part bonne', async () => {
  const p = await split('secret', 10, 5);
  const five = p.slice(0, 5);
  for (const i of [0, 20, 41, 60, 148])
    await assert.rejects(combine([damage(p[0], i), ...p.slice(1, 5)].join('\n')), new RegExp(`n° ${number(p[0])}\\.`));
  // toutes abîmées au même endroit : la liste reste exacte
  assert.deepEqual(await combine([...five.map(s => damage(s, 4)), ...p.slice(5)].join('\n')),
    { secret: 'secret', rejected: five.map(number) });
  // erreur dans la somme seule, ou somme absente (anciennes parts)
  assert.deepEqual(await combine(five.map(s => damage(s, 2, 4)).join('\n')), { secret: 'secret', rejected: [] });
  assert.deepEqual(await combine(five.map(withoutChecksum).join('\n')), { secret: 'secret', rejected: [] });
  assert.deepEqual(await combine([...five.slice(0, 2).map(withoutChecksum), ...five.slice(2)].join('\n')), { secret: 'secret', rejected: [] });
});

test('une part tient dans un QR code jusqu’à 1 663 octets de secret', async () => {
  const make = s => { const qr = qrcode(0, 'M'); qr.addData(s); qr.make(); };
  make((await split('a'.repeat(1663), 255, 100))[0]);
  const [tooLong] = await split('a'.repeat(1664), 2, 2);
  assert.throws(() => make(tooLong));
});

test('format à recopier : exemple figé', async () => {
  assert.equal(await toManual(fixed[0]), [
    'Part 5 : 9 lignes, seuil 3',
    ' 1 KVYW GTM0 AAAN G1KF 6453  CW',
    ' 2 HT35 BP9A AQWN 5VVK PQY2  8E',
    ' 3 YVHB J5BJ 5AX0 AS9H B1RS  8X',
    ' 4 0ZJW CSFS RX75 KXPX 245C  M3',
    ' 5 E84X B7PZ CK0T YNQ5 NYKS  J8',
    ' 6 KFH9 C44J JSHD GHTM VHYB  97',
    ' 7 BZ0B 7PET EP30 919P Y3NQ  31',
    ' 8 VJTA 8R0B QXKY 2VM6 ZCQZ  TQ',
    ' 9 JDAG 2SKZ XM5T QZ4F 0660  K0',
  ].join('\n'));
});

test('format à recopier : saisies tolérées', async () => {
  const [a, b, c] = await Promise.all(fixed.map(toManual));
  const expected = { secret: 'créé avant Privy 🔑', rejected: [] };
  const eachLine = (text, change) => text.split('\n').map((line, i) => i ? change(line) : line).join('\n');
  for (const text of [
    [a, b, c].join('\n'),
    [a, b, c].join('\n\n').toLowerCase().replaceAll('\n', '\r\n'),
    [eachLine(a, l => l.slice(0, 3) + l.slice(3).replaceAll('0', 'O').replaceAll('1', 'l').replaceAll('V', 'u')), b, c].join('\n'),
    [eachLine(a, l => l.slice(0, 3) + l.slice(3).replaceAll(' ', '')), eachLine(b, l => l.replace(/^ (\d) /, '$1. ').replaceAll('  ', ' - ')), c].join('\n'),
    [a, b, c].map(m => m.split('\n')).map(([title, ...lines]) => [title, ...lines.reverse()].join('\n\n')).join('\n'),
    [a, b, c].join('\n').replace(/^/gm, '> '),
    `Bonjour,\nvoici ma part :\n\n${a}\n\nCordialement\n${fixed[1]}\n${c}`,
    [a, b, c, fixed[0]].join('\n'), // la même part sous deux formes
  ]) assert.deepEqual(await combine(text), expected, text);

  for (const secret of ['a', 'a'.repeat(63), 'a'.repeat(64), 'é'.repeat(1500)]) {
    const parts = await split(secret, 255, 2);
    assert.equal(await recover((await Promise.all(parts.slice(0, 2).map(toManual))).join('\n')), secret);
  }
});

test('format à recopier : la ligne fautive est désignée', async () => {
  const [a, b, c] = await Promise.all(fixed.map(toManual));
  const fails = (bad, message) => assert.rejects(combine([bad, b, c].join('\n')), message);
  await fails(a.replace('0ZJW', '0ZJX'), /n° 5 \(ligne\(s\) 4\)/);
  await fails(a.replace('0ZJW', '0ZW'), /n° 5 \(ligne\(s\) 4\)/);
  await fails(a.replace('0ZJW', 'Z0JW').replace('B7PZ', '87PZ'), /n° 5 \(ligne\(s\) 4, 5\)/);
  await fails(a.split('\n').slice(0, -1).join('\n'), /n° 5 \(ligne\(s\) 9\)/);
  await fails(a.replace(/^ 2 .*$/m, b.split('\n')[2]), /n° 5 \(ligne\(s\) 2\)/); // ligne d'une autre part
  await fails(a.replace(/^ 2 /m, ' 3 '), /n° 5 \(ligne\(s\) 2\)/); // numéro de ligne faux
  for (const title of ['Part 6 : 9 lignes, seuil 3', 'Part 5 : 8 lignes, seuil 3', 'Part 5 : 9 lignes, seuil 2'])
    await fails(a.replace(/^.*/, title), /\(vérifiez surtout son titre\)/);
  // seul le contrôle est mal recopié : la part reste utilisable
  assert.equal(await recover([a.replace('M3', 'M4'), b, c].join('\n')), 'créé avant Privy 🔑');
  // il reste assez de bonnes parts
  const parts = await split('secret', 4, 3);
  const incomplete = (await toManual(parts[0])).replace(/^ 5 .*\n/m, '');
  assert.deepEqual(await combine([incomplete, ...parts.slice(1)].join('\n')), { secret: 'secret', rejected: [number(parts[0])] });
});

test('autonome.html est à jour et ne dépend d’aucun autre fichier', () => {
  const page = readFileSync(`${__dirname}/autonome.html`, 'utf8');
  assert.ok(page === build(), 'lancez « node build.js »');
  assert.doesNotMatch(page, /<script src=|<link rel="stylesheet"|-src 'self'|<a /);
});

const python = ['python3', 'python'].find(name => spawnSync(name, ['-c', 'import sys; sys.exit(sys.version_info < (3, 8))']).status === 0);
test('decodeur.py relit les parts sans la page', { skip: !python && 'Python 3.8 ou plus est introuvable' }, async t => {
  const dir = mkdtempSync(`${tmpdir()}/shamir-`);
  t.after(() => rmSync(dir, { recursive: true }));
  const run = (input, ...files) => {
    const { status, stdout, stderr } = spawnSync(python, ['-I', `${__dirname}/decodeur.py`, ...files], { input, encoding: 'utf8' });
    return status ? stderr : stdout.replaceAll('\r', '');
  };
  const old = 'créé avant Privy 🔑\n';
  assert.equal(run(fixed.join('\n')), old);
  assert.equal(run((await Promise.all(fixed.map(toManual))).join('\n')), old);
  for (const [secret, n, k] of [['a', 2, 2], ['a'.repeat(64), 5, 3], ['é🔑\n\u0080'.repeat(30), 9, 7]]) {
    const parts = (await split(secret, n, k)).slice(-k);
    const files = parts.map((part, i) => {
      writeFileSync(`${dir}/${i}.txt`, `Partage de secret : part n° ${number(part)}\n\n${part}\n`);
      return `${dir}/${i}.txt`;
    });
    assert.equal(run('', ...files), `${secret}\n`);
    assert.equal(run([await toManual(parts[0]), ...parts].join('\n')), `${secret}\n`); // une part sous deux formes
  }
  const [a, b, c] = await split('secret', 3, 2), [foreign] = await split('autre', 3, 2);
  assert.match(run('bonjour'), /aucune part/);
  assert.match(run(a), /manque 1/);
  assert.match(run(`${a}\n${damage(b, 0)}`), new RegExp(`n° ${number(b)} est abîmée`));
  assert.match(run(`${a}\n${withoutChecksum(damage(b, 0))}`), /déchiffrement impossible/);
  assert.match(run([a, b, c, foreign].join('\n')), /même partage/);
  assert.match(run(`${a}\n${(await toManual(b)).replace(/^ 4 .*$/m, ' 4 0000')}`), /lignes 4\./);
});
