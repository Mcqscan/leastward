# Questions aux mainteneurs de Biscuit

Version concernée : biscuit-python 0.4.0.

## 1) Contributions

Quelle est votre approche des contributions et des PR (*pull requests*) sur le dépôt biscuit-python ?

## 2) Atténuation sans la clé publique racine

Nous avons ouvert l'issue [#62](https://github.com/eclipse-biscuit/biscuit-python/issues/62) : dans biscuit-python 0.4.0, `UnverifiedBiscuit` expose `append`, mais pas `to_base64` ni `to_bytes`. Nous en concluons qu'en Python, il faut encore la clé publique racine pour atténuer un token et le sérialiser, alors que la spécification ne l'exige pas. Cette conclusion est-elle correcte, ou existe-t-il un moyen que nous n'avons pas vu ?

## 3) Relecture des tokens

Nous relisons les tokens pour montrer à un client ce qu'un token autorise encore, et pour expliquer un refus. La seule représentation dont nous disposons est le texte Datalog que Biscuit produit ; nous le parsons donc.

### a) Affichage

Ce texte ne supporte pas l'aller-retour : l'affichage n'échappe pas les chaînes que le parseur accepte sous forme échappée. Par exemple, `"q\"r"` est affiché `"q"r"`. Nous y voyons un bug. Nous aimerions le signaler avec un test en échec, puis proposer un correctif si vous êtes d'accord.

### b) Accès structuré

Il n'existe pas d'autre moyen de lire les checks d'un bloc. Est-ce un choix délibéré, ou simplement pas encore implémenté ? Le texte nous convient dans les deux cas ; nous aimerions seulement connaître votre position.
