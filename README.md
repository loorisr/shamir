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

Gardez une copie de ce dépôt avec vos parts : il faut cet outil, ou le format ci-dessous, pour les relire.

## Fonctionnement

1. Le secret est complété à un multiple de 64 octets (`0x80` puis des zéros), puis chiffré
   en AES-256-GCM avec une clé aléatoire à usage unique et un IV nul de 12 octets.
2. La clé est partagée par [shamir-secret-sharing](https://github.com/privy-io/shamir-secret-sharing)
   0.0.4, de Privy : un polynôme aléatoire de degré *k* − 1 par octet, sur GF(2⁸) modulo
   x⁸ + x⁴ + x³ + x + 1. La part numéro *x* (aléatoire, de 1 à 255) contient les valeurs en *x*.
3. Une part s'écrit `shamir1.<k>.<x>.<base64url(valeurs (32 octets) ‖ texte chiffré ‖ tag GCM (16 octets))>`.

À la reconstitution, GCM détecte une part fausse ou abîmée (mais pas laquelle) : la page affiche
une erreur, jamais un faux secret. Une part révèle *k*, son numéro et
la taille du secret arrondie à 64 octets.

Le schéma reprend celui de [sss](https://github.com/dsprenkels/sss), avec AES-GCM à la place
de XSalsa20-Poly1305 : **les parts créées avec sss-node ne sont pas lisibles ici**.

## Audit

Selon ses auteurs, la bibliothèque de Privy a été auditée par
[Cure53](https://cure53.de/audit-report_privy-sss-library.pdf) et
[Zellic](https://github.com/Zellic/publications/blob/master/Privy_Shamir_Secret_Sharing_-_Zellic_Audit_Report.pdf).
Elle est copiée dans `vendor/` sous licence Apache-2.0, avec une enveloppe pour le chargement par
`<script>`. Le reste (chiffrement, format des parts, page) n'a pas été audité.

## Tests

```shell
node --test
```
