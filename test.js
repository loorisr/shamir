const test = require('node:test');
const assert = require('node:assert/strict');
const { split, combine } = require('./shamir.js');

test('les parts créées avant le passage à la bibliothèque de Privy restent lisibles', async () => {
  assert.equal(await combine(`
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
    if (group.length >= 3) assert.equal(await combine(group.reverse().join('\n')), secret);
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
  assert.equal(await combine(all.join(' ')), 'x');
  for (const s of ['a'.repeat(63), 'a'.repeat(64), '\u0080\0\0', '\uFEFFa', 'é'.repeat(100000)])
    assert.equal(await combine((await split(s, 2, 2)).join('\n')), s);
});

test('la longueur du secret est masquée', async () => {
  const [[a], [b]] = [await split('a', 2, 2), await split('a'.repeat(63), 2, 2)];
  assert.equal(a.length, b.length);
});

test('entrées invalides', async () => {
  for (const [n, k] of [[3, 1], [2, 3], [256, 2], [2.5, 2], [NaN, 2]])
    await assert.rejects(split('x', n, k), /Il faut/);
  await assert.rejects(split('', 3, 2), /vide/);
  const [a, b] = await split('x', 3, 2);
  const [, other] = await split('x', 3, 2);
  await assert.rejects(combine(''), /Aucune/);
  await assert.rejects(combine(`${a}\n${a}`), /manque 1/);
  await assert.rejects(combine(`${a}\n${other}`), /même partage/);
  await assert.rejects(combine(`${a}\nbonjour`), /illisible/);
  const i = b.lastIndexOf('.') + 1;
  const damaged = b.slice(0, i) + (b[i] === 'A' ? 'B' : 'A') + b.slice(i + 1);
  await assert.rejects(combine(`${a}\n${damaged}`), /Déchiffrement/);
  await assert.rejects(combine(`${a}\n${b}\n${damaged}`), /même numéro/);
});
