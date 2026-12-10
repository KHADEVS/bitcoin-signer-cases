# Ce que prouve votre appareil de signature

Un court guide pour celles et ceux qui signent leurs transactions Bitcoin avec SeedSigner, Krux ou
Specter DIY : ce que prouve l'écran de vérification, ce que veut dire chaque avertissement, et que faire
quand l'appareil refuse.

Il a été écrit à partir du code des versions actuelles : SeedSigner 0.8.8, Krux v26.11.0 et Specter DIY
v1.10.5. Une version plus récente peut formuler un avertissement autrement, ou en ajouter. Les cas de ce
dépôt testent ce que font les appareils ; voir [Sources](#sources).

Les textes des écrans sont cités tels que l'appareil les affiche réglé en français (SeedSigner et Krux),
avec l'anglais entre parenthèses. Specter DIY n'existe qu'en anglais.

[English version](guide.md)

## La règle

Votre ordinateur ou votre téléphone prépare la transaction, et votre appareil la signe. Considérez cet
ordinateur comme si quelqu'un d'autre pouvait le contrôler : un logiciel malveillant peut changer ce
qu'il vous montre, et changer la transaction qu'il envoie à l'appareil. L'écran de l'appareil est le
seul auquel vous pouvez vous fier. Lisez-le, et ne signez que ce qu'il affiche.

## Ce que prouve l'écran de vérification

- **Où va l'argent, et combien.** L'appareil lit lui-même chaque sortie de la transaction. Les adresses
  et les montants affichés sur son écran sont ceux que vous signez.
- **Ce qui vous revient, une fois que l'appareil l'a vérifié.** L'ordinateur peut appeler n'importe
  quelle sortie « monnaie » (le reste qui revient à votre portefeuille ; SeedSigner dit « rendu »).
  L'appareil vérifie cette affirmation : l'adresse doit se déduire de votre seed ou, pour un
  portefeuille multisig, du descripteur de portefeuille que vous avez chargé. SeedSigner 0.8.8 marque la
  monnaie d'un multisig « Unverified Change » (monnaie non vérifiée) quand seul votre descripteur peut la
  confirmer (voir plus bas).
- **Les frais,** calculés à partir des montants des pièces que vous dépensez. Ils sont justes quand
  l'appareil a pu vérifier ces montants. Krux vous prévient quand il n'a pas pu. SeedSigner ne le fait
  pas pour les pièces segwit (sauf taproot), parce que la plupart des logiciels ne fournissent pas ce
  qu'il faut pour cette vérification. Le risque vient d'un ordinateur qui vous fait signer plusieurs fois
  le même paiement : il peut réunir ces signatures en un paiement aux frais bien plus élevés que ceux
  affichés. Si on vous demande de signer un paiement une deuxième fois, cherchez d'abord pourquoi.

## Ce qu'il ne prouve pas

- **Que l'adresse est bien celle que vous vouliez payer.** L'appareil ne peut pas savoir qui vous
  vouliez payer. Comparez l'adresse entière affichée sur l'appareil avec celle que le destinataire vous
  a donnée, par un canal que l'ordinateur ne contrôle pas. Un logiciel qui remplace les adresses peut
  changer le milieu d'une adresse aussi facilement que son début et sa fin.
- **Que votre logiciel retrouvera votre monnaie plus tard.** Les logiciels de portefeuille cherchent vos
  pièces parmi les premières adresses de votre portefeuille. Une monnaie envoyée beaucoup plus loin vous
  appartient toujours, mais elle peut sembler perdue tant que personne ne cherche plus loin. Krux et
  SeedSigner vous préviennent. Specter DIY montre le numéro de l'adresse dans le nom de la sortie (par
  exemple « Savings change #12 »).

## Les avertissements

### SeedSigner 0.8.8

Si votre SeedSigner est en version 0.8.7 ou plus ancienne, [mettez-le à jour](https://github.com/SeedSigner/seedsigner/releases/tag/0.8.8)
avant de signer à nouveau. La 0.8.8 corrige
[six cas](https://github.com/SeedSigner/seedsigner/tree/dev/docs/security_advisories/0.8.8)
où l'écran de vérification pouvait se tromper sur la destination d'une partie de l'argent, et elle formule
ses avertissements autrement.

La plupart des avertissements de la 0.8.8 ne sont pas encore traduits : l'appareil les affiche en anglais
même quand il est réglé en français. Ils sont cités ici tels qu'ils apparaissent.

| À l'écran | Ce que ça veut dire | Que faire |
| --- | --- | --- |
| « Unverified Change » ou « Unverified Self-Transfer » (multisig) | Une des clés de cette adresse est à vous. L'appareil ne peut pas savoir à qui sont les autres. | N'ignorez pas. Choisissez « Vérifier le rendu multisig » (ou « Vérifier l'adresse multisig ») et scannez le descripteur que vous avez gardé à la création du portefeuille, pas la copie que l'ordinateur vous montre maintenant. |
| « Wrong Descriptor », « Descriptor Mismatch » | Le descripteur que vous avez scanné n'est pas celui du portefeuille dont cette transaction dépense les pièces. | Revenez en arrière et scannez le descripteur gardé à la création du portefeuille. S'il est refusé lui aussi, rejetez la transaction. |
| Un montant en sats, puis « This transaction burns these sats in OP_RETURN outputs. » | Ces pièces partent dans une sortie que personne ne pourra jamais dépenser. | Arrêtez, sauf si vous vouliez détruire ce montant. |
| « High Fee! » | Les frais dépassent 25 % de ce que vous envoyez. | Arrêtez, sauf si ce sont bien les frais que vous vouliez payer. |
| « Dépensé complètement » (Full Spend!) | Rien ne vous revient : tout ce que vous dépensez va aux destinataires et aux frais. | Normal si vous vouliez vider ces pièces. Sinon, arrêtez. |
| « Distant Address » | La monnaie, ou un transfert vers vous-même, part vers une adresse située plus de 10 000 positions après les pièces que vous dépensez. | Ne signez pas, sauf si vous avez choisi cette adresse vous-même. |
| « Transaction suspecte », avec « Likely an Attack! », « Unsafe Derivation Path » ou « Echec vérification adresse » | Ce que l'ordinateur dit de la transaction ne correspond pas à la transaction : une monnaie qui ne revient pas à votre portefeuille, une clé ou un script qui n'est pas le bon, des montants impossibles à vérifier. Vous ne pouvez que la rejeter. | Rejetez la transaction. Considérez l'ordinateur comme compromis. |
| « Transaction Problem » | La transaction est mal construite, ou d'un type que l'appareil n'accepte pas. Vous ne pouvez que la rejeter. | Rejetez-la, puis voyez [Quand l'appareil refuse](#quand-lappareil-refuse). |
| « Seed Can't Sign » | Aucune des pièces dépensées n'appartient à la seed choisie. | Choisissez la bonne seed. Si c'est la bonne, la transaction n'a pas été faite pour votre portefeuille : arrêtez-vous là. |
| « Erreur dans la transaction », « Echec signature » | Votre seed n'a ajouté aucune signature. | Vérifiez que vous avez choisi la bonne seed. Si c'est la bonne, arrêtez-vous là. |

### Krux v26.11.0

Chaque avertissement se termine par « Procéder ? » (Proceed?). Répondez non, sauf si vous savez
pourquoi il est apparu.

| À l'écran | Ce que ça veut dire | Que faire |
| --- | --- | --- |
| « Descripteur de sortie du portefeuille introuvable. » (Wallet output descriptor not found.) | Un portefeuille multisig ou miniscript dont le descripteur n'est pas chargé : Krux ne peut pas reconnaître votre monnaie. | Chargez d'abord votre descripteur de portefeuille, puis signez. |
| « Inadéquation du chemin » (Path mismatch), avec les lignes « Wallet: » et « PSBT: » | Les pièces que vous dépensez appartiennent à un autre compte, ou à un autre type d'adresse, que le portefeuille chargé sur l'appareil. | Chargez le bon portefeuille, ou arrêtez. |
| « Empreinte digitale manquante dans PSBT » (Fingerprint unset in PSBT) | La transaction ne donne pas l'empreinte de votre clé, et Krux la complète pour signer. Cela arrive quand le portefeuille a été ajouté sur l'ordinateur à partir d'une xpub seule. | Continuez si vous avez installé votre portefeuille ainsi. Sinon, arrêtez. |
| « Montants d'entrée non vérifiés ! » « Les frais affichés peuvent être inférieurs aux frais réels. » (Unverified input amounts!) | La transaction dépense deux pièces ou plus sans leurs transactions précédentes : leurs montants ne reposent que sur la parole de l'ordinateur. | Demandez à votre logiciel d'inclure les transactions précédentes, puis recommencez. |
| « Adresse distante ! » … « Votre portefeuille pourrait ne pas la trouver. » (Distant address!) | La monnaie, ou un transfert vers vous-même, part vers une adresse située plus de 1 000 positions après les pièces que vous dépensez. | Ne signez pas, sauf si vous avez choisi cette adresse vous-même. |
| « Frais élevés ! » x « % du montant. » (High fees!) | Les frais font 10 % ou plus de ce que vous envoyez. | Arrêtez, sauf si ce sont bien les frais que vous vouliez payer. |

### Specter DIY v1.10.5 (en anglais seulement)

| À l'écran | Ce que ça veut dire | Que faire |
| --- | --- | --- |
| Unknown wallet in inputs! … we can't verify change address. | Certaines pièces dépensées n'appartiennent à aucun portefeuille connu de l'appareil : il ne peut pas vérifier ce qui vous revient. | Arrêtez, sauf si vous savez d'où viennent ces pièces. |
| Mixed inputs from different wallets! (ou : Multiple unknown inputs may be from different wallets!) | La transaction dépense des pièces de plusieurs portefeuilles. | Arrêtez, sauf si vous l'avez fait exprès. |
| Invalid change metadata! | L'ordinateur a présenté une sortie comme votre monnaie, et elle ne l'est pas. | Ne signez pas. Considérez l'ordinateur comme compromis. |
| This output goes to your wallet's change address …, but the transaction contains unknown inputs. | La sortie est à vous, mais l'appareil ne peut pas la compter comme monnaie ici : il l'affiche comme un paiement vers votre portefeuille. | Continuez seulement si vous connaissez toutes les pièces dépensées. |
| Custom SIGHASH flags are used! | Une signature avec ces options permet à quelqu'un d'autre de modifier une partie de la transaction après votre signature. | Choisissez le bouton « Only sign … », qui garde les options par défaut, ou « Cancel », sauf si vous savez pourquoi ces options sont là. |
| The transaction is already signed! | Chaque entrée porte déjà une signature. | Il n'y a rien à ajouter. Ne continuez pas. |

## Quand l'appareil refuse

Un refus veut dire que l'appareil a trouvé la transaction incohérente : des montants qui ne
correspondent pas aux pièces dépensées, une monnaie qui n'est pas à vous, une clé qui n'appartient pas
au portefeuille.

- N'essayez pas de la faire signer autrement : un autre appareil, une autre application, une ancienne
  version, un réglage désactivé.
- Recommencez depuis l'ordinateur : refaites la transaction, et vérifiez le logiciel de portefeuille et
  l'endroit d'où il a été téléchargé.
- Si cela se reproduit avec une transaction que vous avez faite vous-même sur un ordinateur de
  confiance, prévenez les mainteneurs de l'appareil
  ([SeedSigner](https://github.com/SeedSigner/seedsigner),
  [Krux](https://github.com/selfcustody/krux),
  [Specter DIY](https://github.com/cryptoadvance/specter-diy)).

## Avant d'approuver

1. L'adresse du destinataire correspond en entier à celle qu'on vous a donnée, vérifiée par un autre
   canal.
2. Le montant envoyé et les frais sont ceux que vous attendez.
3. Ce qui vous revient apparaît comme de la monnaie sur l'appareil, pas comme un paiement.
4. Vous comprenez chaque avertissement que vous avez vu.
5. Dans le doute, ne signez pas. Les pièces qui restent dans votre portefeuille sont en sécurité.

## Sources

Les avertissements ont été lus dans le code de chaque appareil, à la version indiquée :

- SeedSigner 0.8.8 : `src/seedsigner/views/psbt_views.py` et `src/seedsigner/models/psbt_parser.py`,
  textes français du dépôt `seedsigner-translations` à la version qu'utilise la 0.8.8 ;
- Krux v26.11.0 : `src/krux/pages/home_pages/home.py`, `src/krux/psbt.py`, textes français de
  `i18n/translations/fr-FR.json` ;
- Specter DIY v1.10.5 : `src/apps/wallets/manager.py`.

Ce qu'ont fait SeedSigner 0.8.8 et Krux v26.11.0 sur chaque cas de ce dépôt est dans
[results/MATRIX.md](../results/MATRIX.md) et [results/QR-MATRIX.md](../results/QR-MATRIX.md).
