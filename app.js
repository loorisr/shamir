const $ = id => document.getElementById(id);

async function copy(button, text) {
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = 'Copié ✓';
  } catch {
    button.textContent = 'Échec';
  }
  setTimeout(() => { button.textContent = 'Copier'; }, 1500);
}

function download(name, text) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

// La part est en dernier, après une ligne vide : le fichier entier peut être collé dans « Reconstituer »
function shareFile(share, k, number) {
  return `Partage de secret : part n° ${number}

Cette part est un morceau d'un secret. Seule, elle ne permet pas de le retrouver :
il faut réunir ${k} parts différentes du même partage.
Gardez-la en lieu sûr et ne la publiez pas.

Pour retrouver le secret, ouvrez le fichier autonome.html remis avec cette part, si possible
sans connexion internet, et collez les ${k} parts dans « Reconstituer ».

Si vous ne l'avez pas, demandez-le aux autres détenteurs. Il vient de ce dépôt, où le format des
parts est aussi décrit : https://github.com/loorisr/shamir
Avec le temps, cette adresse peut changer de propriétaire : ne collez jamais vos parts dans une
page en ligne sans l'avoir fait vérifier.

${share}
`;
}

async function qrImage(share, number) {
  // 0 : plus petite taille possible. Q résiste mieux aux taches que M, et mieux que H, plus dense
  // (mesuré avec ZXing et jsQR). Au-delà de 482 caractères, Q deviendrait difficile à scanner.
  const qr = qrcode(0, share.length <= 482 ? 'Q' : 'M');
  qr.addData(share);
  qr.make(); // échoue si la part est trop longue
  const image = new Image();
  image.src = qr.createDataURL(4);
  image.alt = `QR code de la part ${number}`;
  return image;
}

async function manualCopy(share) {
  const figure = document.createElement('figure');
  const text = document.createElement('pre');
  const caption = document.createElement('figcaption');
  text.textContent = await toManual(share);
  text.tabIndex = 0;
  caption.textContent = 'Recopiez tout, avec le titre et les numéros de ligne. Il n’y a jamais de I, L, O ni U : '
    + 'ce sont des 1, 0 ou V. Les deux derniers caractères vérifient la ligne.';
  figure.append(text, caption);
  return figure;
}

// Crée l'élément au premier clic, puis l'affiche ou le masque
function toggler(item, create) {
  let creation;
  return async button => {
    const first = !creation;
    creation ??= create();
    try {
      const element = await creation;
      if (first) item.append(element);
      else element.hidden = !element.hidden;
      button.setAttribute('aria-expanded', !element.hidden);
    } catch {
      button.textContent = 'Trop long pour un QR code';
      button.disabled = true;
    }
  };
}

function shareItem(share) {
  const [, k, number] = share.split('.');
  const item = document.createElement('li');
  const code = document.createElement('code');
  const actions = document.createElement('div');
  item.dataset.number = number;
  code.textContent = share;
  code.tabIndex = 0;
  for (const [label, action] of [
    ['Copier', button => copy(button, share)],
    ['Télécharger', () => download(`part-${number}.txt`, shareFile(share, k, number))],
    ['QR code', toggler(item, () => qrImage(share, number))],
    ['À recopier', toggler(item, () => manualCopy(share))],
  ]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = label;
    button.setAttribute('aria-label', `${label}, part ${number}`);
    button.onclick = () => action(button);
    actions.append(button);
  }
  item.append(code, actions);
  return item;
}

// Une modification du formulaire efface le résultat, qui n'y correspondrait plus
function bind(name, run) {
  const clear = () => {
    $(`${name}-error`).textContent = '';
    $(`${name}-result`).hidden = true;
  };
  $(`${name}-form`).addEventListener('input', clear);
  $(`${name}-form`).addEventListener('submit', async event => {
    event.preventDefault();
    clear();
    try {
      await run();
      $(`${name}-result`).hidden = false;
    } catch (error) {
      $(`${name}-error`).textContent = error.message;
    }
  });
}

$('total').addEventListener('input', () => { $('threshold').max = $('total').value; });

bind('split', async () => {
  const n = $('total').valueAsNumber, k = $('threshold').valueAsNumber;
  const shares = await split($('secret').value, n, k);
  $('summary').textContent = `${k} de ces ${n} parts suffisent. ` + (n > k
    ? `Vous pouvez en perdre ${n - k}.`
    : 'Attention : si une seule est perdue, le secret l’est aussi.');
  $('shares').replaceChildren(...shares.map(shareItem));
});

bind('combine', async () => {
  const { secret, rejected } = await combine($('parts').value);
  $('recovered').textContent = secret;
  $('rejected').textContent = rejected.length
    ? `Part(s) ignorée(s), car abîmée(s) : n° ${rejected.join(', ')}.`
    : '';
});
$('copy-secret').onclick = event => copy(event.target, $('recovered').textContent);
