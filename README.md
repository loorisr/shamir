# shamir

Page web statique pour découper un secret en *n* parts, dont *k* suffisent à le
reconstituer ([partage de Shamir](https://fr.wikipedia.org/wiki/Partage_de_cl%C3%A9_secr%C3%A8te_de_Shamir)).
Tout se passe dans le navigateur : aucun serveur, rien à installer, aucune connexion sortante.

**En ligne : <https://loorisr.github.io/shamir/>**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="captures/sombre.png">
  <img src="captures/clair.png" alt="La page sur ordinateur : à gauche, un secret découpé en 5 parts dont 3 suffisent ; à droite, le secret reconstitué à partir de 3 parts.">
</picture>

<details>
<summary>Sur mobile</summary>
<img src="captures/mobile.png" width="320" alt="La page sur mobile : les deux formulaires sont l'un sous l'autre.">
</details>

## Utilisation

Ouvrir `index.html`, directement depuis le disque (y compris hors ligne) ou via un
hébergement statique en HTTPS.

Chaque part peut être copiée, téléchargée dans un fichier texte avec son mode d'emploi, ou affichée
en QR code (pour un secret d'environ 1 600 octets au plus). Le QR code contient la part en texte :
lisez-le avec une application de lecture, puis collez le texte obtenu dans la page. Pour un secret de
moins de 256 octets, il tolère une tache d'environ 15 % de sa surface, hors des trois grands carrés
d'angle. Au-delà, il est moins résistant.

Pour écrire une part sur papier, « À recopier » l'affiche en lignes numérotées, sans caractères
ambigus. Saisissez-la ensuite dans la page, titre et numéros de ligne compris : les majuscules et les
espaces ne comptent pas, et la page indique les lignes à vérifier.

```
Part 5 : 9 lignes, seuil 3
 1 KVYW GTM0 AAAN G1KF 6453  CW
 2 HT35 BP9A AQWN 5VVK PQY2  8E
 …
```

Pour reconstituer, collez les parts à la suite, dans n'importe quel ordre. Le texte autour et les lignes
coupées par un e-mail ne gênent pas. S'il y a plus de parts que nécessaire, celles qui sont abîmées
sont écartées et signalées.

Si des parts viennent de partages différents, la page s'arrête et indique lesquelles vont ensemble. Elle ne
choisit pas : une personne qui détient une seule part pourrait en fournir d'autres, créées par elle, pour
faire afficher un faux secret.

### Sur un autre site

`index.html` a besoin des autres fichiers. Pour n'en copier qu'un, prenez [`autonome.html`](autonome.html) :
c'est la même page, styles et scripts compris. Vous pouvez le renommer, mais pas modifier ses styles ni ses
scripts : la CSP les bloquerait. Le site doit être en HTTPS.

### Pour un secret important

La version en ligne dépend de GitHub et du compte qui la publie. Préférez une copie locale :

1. téléchargez ce dépôt (*Code → Download ZIP*) et décompressez-le ;
2. coupez la connexion et ouvrez `index.html` dans une fenêtre privée, sans extensions ;
3. vérifiez que les parts redonnent bien le secret avant de supprimer l'original ;
4. fermez la fenêtre et videz le presse-papiers.

Remettez [`autonome.html`](autonome.html) à chaque personne avec sa part, pour qu'elle n'ait pas besoin du
site : si un compte GitHub est supprimé, quelqu'un d'autre peut reprendre son nom et publier une fausse page
à la même adresse.

### Sans navigateur

[`decodeur.py`](decodeur.py) retrouve le secret avec Python 3.8 ou plus, sans rien installer d'autre :

```shell
python3 decodeur.py part-12.txt part-34.txt part-56.txt
```

Il lit les fichiers téléchargés et le format à recopier. Il est indépendant du code de la page, et plus strict :
une seule part abîmée ou étrangère l'arrête.

## Fonctionnement

1. Le secret est complété à un multiple de 64 octets (`0x80` puis des zéros), puis chiffré
   en AES-256-GCM avec une clé aléatoire à usage unique et un IV nul de 12 octets.
2. La clé est partagée par [shamir-secret-sharing](https://github.com/privy-io/shamir-secret-sharing)
   0.0.4, de Privy : un polynôme aléatoire de degré *k* − 1 par octet, sur GF(2⁸) modulo
   x⁸ + x⁴ + x³ + x + 1. La part numéro *x* (aléatoire, de 1 à 255) contient les valeurs en *x*.
3. Une part s'écrit `shamir1.<k>.<x>.<base64url(valeurs (32 octets) ‖ texte chiffré ‖ tag GCM (16 octets))>.<contrôle>`.
   Le contrôle est formé des 6 premiers caractères du SHA-256, en base64url, de tout ce qui précède
   son point. Il désigne une part mal recopiée ; les premières parts créées n'en ont pas.

Le format à recopier contient les mêmes octets en base32 de Crockford, par lignes de 20 caractères suivies
de 2 caractères de contrôle : les 10 premiers bits du SHA-256 de
`shamir1.<k>.<x>.<nombre de lignes>.<numéro de ligne>.<les 20 caractères>`.

À la création, toutes les parts sont relues avant d'être affichées. À la reconstitution, la page compare
d'abord les textes chiffrés, identiques dans toutes les parts d'un même partage : si deux parts ont moins de
la moitié de leurs octets en commun, elle s'arrête. La somme de contrôle ne suffirait pas, car on peut la
fausser exprès pour faire passer une part étrangère pour une part abîmée. Ensuite, GCM valide le
résultat : si une part est fausse ou abîmée, la page essaie sans elle, et affiche une erreur s'il n'en
reste pas assez. Une part révèle *k*, son numéro et la taille du secret arrondie à 64 octets.

Le schéma reprend celui de [sss](https://github.com/dsprenkels/sss), avec AES-GCM à la place
de XSalsa20-Poly1305 : **les parts créées avec sss-node ne sont pas lisibles ici**.

## Audit

Selon ses auteurs, la bibliothèque de Privy a été auditée par
[Cure53](https://cure53.de/audit-report_privy-sss-library.pdf) et
[Zellic](https://github.com/Zellic/publications/blob/master/Privy_Shamir_Secret_Sharing_-_Zellic_Audit_Report.pdf).
Elle est copiée dans `vendor/` sous licence Apache-2.0, avec une enveloppe pour le chargement par
`<script>`. Le reste (chiffrement, format des parts, page, décodeur Python) n'a pas été audité par un
professionnel.

## Tests

```shell
node --test
```

Après une modification de la page, `node build.js` régénère `autonome.html`.

## Licence

[MIT](LICENSE). Bibliothèques copiées dans `vendor/` :
[shamir-secret-sharing](https://github.com/privy-io/shamir-secret-sharing) 0.0.4 (Apache-2.0) et
[qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 2.0.4 (MIT, non modifiée).
