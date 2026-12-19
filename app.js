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

function shareItem(share) {
  const number = share.split('.')[2];
  const item = document.createElement('li');
  const code = document.createElement('code');
  const button = document.createElement('button');
  item.dataset.number = number;
  code.textContent = share;
  code.tabIndex = 0;
  button.type = 'button';
  button.textContent = 'Copier';
  button.setAttribute('aria-label', `Copier la part ${number}`);
  button.onclick = () => copy(button, share);
  item.append(code, button);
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
  $('recovered').textContent = await combine($('parts').value);
});
$('copy-secret').onclick = event => copy(event.target, $('recovered').textContent);
