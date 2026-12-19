const test = require('node:test');
const assert = require('node:assert/strict');
const { split, combine } = require('./shamir.js');
const qrcode = require('./vendor/qrcode-generator.js');

const recover = async text => (await combine(text)).secret;
// Change un caractère d'une part : champ 3 = corps (0 à 41 : morceau de clé ; ensuite : texte chiffré), 4 = somme de contrôle
const damage = (share, i, field = 3) => {
  const parts = share.split('.');
  parts[field] = parts[field].slice(0, i) + (parts[field][i] === 'A' ? 'B' : 'A') + parts[field].slice(i + 1);
  return parts.join('.');
};
const withoutChecksum = share => share.slice(0, share.lastIndexOf('.'));
const number = share => Number(share.split('.')[2]);

test('les parts créées avant le passage à la bibliothèque de Privy restent lisibles', async () => {
  assert.equal(await recover(`
    shamir1.3.5.nv3IaoBSlVgGbzEKOOhlXZKlX5Uu9ztfwvbiuRVyKroFZTFYcZB-XGZfnHTln23REKxyCdWe32TBr1blr6eZvilhCSlmLYR1TcfLX8Cz2dp1hgSFNvDrfctKRgC79n4W6G-y_5NVAWZ_7Qur_I8BjA
    shamir1.3.1.0_fK0Sc6BdxNhrj0nR1AwCVVQ5JxQDVAeXm1alWmspMFZTFYcZB-XGZfnHTln23REKxyCdWe32TBr1blr6eZvilhCSlmLYR1TcfLX8Cz2dp1hgSFNvDrfctKRgC79n4W6G-y_5NVAWZ_7Qur_I8BjA
    shamir1.3.3.PYvk03hcdbmYcdHR_5y7Eg7loXWXvV7tRwc0PgwTJ-wFZTFYcZB-XGZfnHTln23REKxyCdWe32TBr1blr6eZvilhCSlmLYR1TcfLX8Cz2dp1hgSFNvDrfctKRgC79n4W6G-y_5NVAWZ_7Qur_I8BjA
  `), 'créé avant Privy 🔑');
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
  const [foreign] = await split('autre', 3, 2);
  const bad = [damage(p[0], 5), damage(p[1], 100), p[2].slice(0, -10), damage(p[3], 20)];
  assert.deepEqual(await combine([...bad, foreign, ...p.slice(4)].join('\n')),
    { secret: 'secret', rejected: [...p.slice(0, 4), foreign].map(number) });
  // même numéro, contenu différent
  assert.deepEqual(await combine([damage(p[4], 0), ...p.slice(4)].join('\n')), { secret: 'secret', rejected: [number(p[4])] });
  // une de trop abîmée
  await assert.rejects(combine([...bad, ...p.slice(5)].join('\n')), /abîmée/);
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
