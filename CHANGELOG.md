# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [Versionnage sémantique](https://semver.org/lang/fr/) :
`MAJEUR.MINEUR.CORRECTIF`, tags Git `vX.Y.Z` identiques à la version de `Cargo.toml`.

## [Non publié]

## [0.11.0] - 2026-12-22

### Ajouté
- Coffres `.rsvc` dans l'explorateur : icône de document propre (bouclier ambré sur feuille sombre) et ouverture par double-clic, le coffre étant ajouté à la liste et sélectionné (toujours verrouillé). Réglage « Ouvrir les coffres avec Rusty Seal » dans les Paramètres ; une extension déjà réclamée par un autre programme n'est jamais prise.

### Modifié
- Kit Rusty Suite v0.30.0.
- Suisse allemand : « ß » remplacé par « ss » dans les textes restants.

## [0.10.5] - 2026-12-14

### Modifié
- Plus aucun lancement de PowerShell ni d'`icacls` (les antivirus y voient un comportement suspect). Liste du magasin de certificats, vérification d'une clé, signature Authenticode (programmes et scripts) et signature des `.sig` passent par l'API de Windows (CryptoAPI, CNG, SignerSignEx2). Un fichier PFX est chargé en mémoire seulement : sa clé n'est jamais écrite sur le disque ni ajoutée au magasin. Une clé du magasin (carte, jeton) signe toujours les programmes d'un lot par un seul appel à `signtool` quand il est installé.
- Lecteur de certificats et vérification des scripts : signatures lues par WinTrust (kit). Un certificat non approuvé par Windows s'affiche « non approuvé » comme avant.
- Droits du coffre réservés au compte courant par l'API de sécurité de Windows ; « Ouvrir le dossier » passe par le kit (`ShellExecuteW`) au lieu de lancer `explorer`.
- Kit Rusty Suite v0.26.0.

## [0.10.4] - 2026-12-04

### Modifié
- Kit Rusty Suite v0.14.0 : la mise à jour automatique sous Linux installe le paquet .deb publié (le binaire brut n'est plus publié).

### Corrigé
- Linux : le logo du programme s'affiche dans le dock et la barre des tâches (identifiant d'application = lanceur du paquet .deb).

## [0.10.3] - 2026-12-02

### Modifié
- Signature rapide, page de résultat : la liste des fichiers signés et de leurs certificats occupe toute la hauteur de la fenêtre (la page défile) au lieu d'une petite zone ; les boutons (Fermer, Ouvrir le dossier, Ouvrir l'application) sont juste sous la bannière, toujours visibles.
- Signature rapide, liste des fichiers à signer : toutes les lignes visibles, sans petite zone qui défile.

## [0.10.2] - 2026-12-01

### Corrigé
- Clé de signature annoncée « certificat introuvable » alors que la carte est branchée et le certificat bien dans Windows : le magasin est maintenant lu directement par Windows (API X509Store) et non plus par le lecteur `Cert:` de PowerShell, qui dépend d'un module parfois non chargé.
- Accents des noms de certificats (« Bänziger ») : les échanges avec PowerShell se font en octets UTF-8, aussi sans console.

### Modifié
- `rusty_seal list-keys` indique si chaque clé est disponible (ou pourquoi elle ne l'est pas), avec le nom du titulaire relu dans Windows.
- Échecs de vérification d'une clé inscrits dans le journal de l'application (diagnostic).

## [0.10.1] - 2026-12-01

### Ajouté
- Signature rapide : les fichiers déjà signés sont détectés à l'ouverture et ne sont pas signés à nouveau (« Déjà signé par … ») ; bouton « Signer quand même » au besoin.
- Clé verrouillée ou introuvable : le logiciel de la clé (proCertum CardManager, SimplySign…) s'ouvre tout seul, puis la clé est revérifiée pendant une minute.
- Pendant la signature avec une carte : rappel que Windows demande le PIN dans sa propre fenêtre (parfois derrière Rusty Seal) ; PIN annulé, faux ou bloqué expliqué clairement.

### Modifié
- Clé du magasin Windows (carte, jeton, SimplySign) : signature directement par signtool, un seul PIN pour tout le lot.
- Signature rapide : avec une clé de signature configurée, le certificat du coffre est replié (« ou avec un certificat du coffre ») ; le mot de passe du coffre n'est demandé que si on le choisit.

### Corrigé
- Nom du certificat d'une clé enregistré avec des accents abîmés par une ancienne version (« B□nziger ») : corrigé automatiquement à la vérification de la clé.

## [0.10.0] - 2026-12-01

### Ajouté
- Mode terminal : `rusty_seal sign --key "<clé>" <fichiers...>` signe tout un lot avec une clé de signature (un seul PIN), relit chaque fichier (signataire, horodatage) et renvoie un code de sortie ; aussi `verify <fichiers...>` et `list-keys`. Options `--no-timestamp` / `--timestamp <url>`, mot de passe PFX par la variable `RUSTY_SEAL_PFX_PASSWORD`.
- Signature rapide : après la signature, une carte par fichier avec le certificat relu dans le fichier (titulaire, émetteur, validité, type de clé, empreinte, horodatage).

### Modifié
- Signature rapide refaite selon la page type « Une tâche » de la charte : cartes de fichiers, réglages, actions alignées à droite, bannière de résultat (plus de style « notification »).
- Onglet Signer : zone de dépôt de la charte, plusieurs fichiers d'un coup (fenêtre, dossier ou glisser-déposer), liste indiquant pour chaque fichier la signature qu'il recevra (Authenticode ou .sig) ; le message sur les programmes n'apparaît plus comme une erreur quand une clé de signature est configurée.

## [0.9.0] - 2026-12-01

### Ajouté
- Lecteur de certificats (nouvelle section) : un ou plusieurs fichiers choisis ou glissés ; pour chacun, état de la signature Authenticode selon Windows, signataire et horodatage, signature `.sig` vérifiée, ou certificats d'un fichier .cer / .crt / .pem / .der (titulaire, émetteur, validité, type de clé, empreinte SHA-256).
- Clé verrouillée ou introuvable : bouton pour ouvrir son logiciel (proCertum CardManager, SimplySign Desktop, SafeNet), puis nouvelle vérification automatique pendant une minute.

### Corrigé
- Signature avec une clé : un programme n'est plus annoncé « signé » sans l'être. Chaque fichier est relu après la signature (signature intégrée au fichier, signataire = certificat choisi) ; si la signature PowerShell n'aboutit pas (clés sur carte), repli automatique sur signtool de Microsoft, sinon erreur claire.

### Modifié
- Fenêtre « Signature rapide » refaite avec les composants de la charte (cartes, titres, bandeau, bouton principal) ; l'avertissement « .sig et non Authenticode » ne s'affiche plus quand une clé de signature signe les programmes en Authenticode.

### Ajouté
- Clés de signature : la clé publique (certificat) d'une clé matérielle, Certum ou PFX peut être conservée dans le coffre, reliée à la clé (bouton « Conserver la clé publique dans le coffre ») ; la clé privée ne quitte jamais la carte.

### Modifié
- Liste des certificats de Windows lisible : nom en gras, puis émetteur (ou « auto-signé »), fin de validité, type de clé, signature de code et Certum ; nom complet en info-bulle.

### Corrigé
- Accents et caractères spéciaux (ä, é…) corrects dans les noms des certificats, du signataire et les chemins des PFX (échanges avec PowerShell en UTF-8).
- Texte « aucune clé de signature » qui débordait à droite.

## [0.8.0] - 2026-12-01

### Ajouté
- Mots de passe : l'œil de la charte sur tous les champs (afficher en maintenant, petite animation), coffre compris.
- Emplacement des coffres : dossier par défaut réglable (paramètres et fenêtre d'ajout), bouton pour l'ouvrir dans l'explorateur, « Créer dans ce dossier » ; les fenêtres d'ouverture partent de ce dossier.
- Certificats : date de délivrance et date d'expiration, la durée en jours se calcule (et inversement).
- Types de clés : RSA 3072 et RSA 8192 en plus de RSA 2048 / 4096, ECDSA P-256 / P-384 et Ed25519 ; taille RSA et courbe ECDSA d'un certificat importé reconnues.
- Clés Certum (carte ou SimplySign) : certificats Certum en tête de liste, horodatage Certum proposé, aide de connexion ; type de clé affiché pour choisir la bonne paire sur une carte qui en porte plusieurs.
- Renommer un certificat (les profils suivent) ; origine affichée à gauche de chaque certificat (créé, PEM, DER).

### Corrigé
- Import de certificat : format détecté par le contenu (un `.cer` texte ou binaire se charge par les deux boutons), et une erreur (coffre verrouillé…) n'affiche plus « importé ».
- Un certificat importé sous un nom déjà utilisé ne remplace plus l'existant : il reçoit le nom « nom (2) ».

### Modifié
- Kit rusty_kit v0.7.3.

## [0.7.0] - 2026-12-01

### Ajouté
- Clés de signature : un certificat renouvelé sur la clé matérielle (même titulaire, nouvelle empreinte) est détecté quand l'ancien est introuvable, expiré ou proche de l'expiration, et le remplace en un clic (« Utiliser le nouveau certificat »).
- Clés de signature : expiration dans les 30 jours signalée ; bouton « Changer de certificat » pour choisir un autre certificat de Windows.
- README : section sur les clés de signature externes (clé matérielle, PFX, signature en ligne par carte virtuelle).

## [0.6.0] - 2026-11-30

### Ajouté
- Clés de signature externes (onglet Profils) : certificat de Windows ou jeton USB
  (SafeNet, YubiKey…), ou fichier PFX/P12 (par exemple sur une clé USB). Profil sans
  secret, utilisable coffre verrouillé ; la clé est vérifiée avant chaque signature
  (jeton branché, fichier présent, mot de passe, expiration) ; le PIN est demandé par
  Windows ou le pilote du jeton, une seule fois par lot.
- Avec une clé externe : signature Authenticode intégrée et horodatée pour les programmes
  et scripts (exe, dll, msi, ps1…), `.sig` habituel pour les autres fichiers.
- Signature rapide (clic droit) et onglet Signer : bloc « Signer avec une clé de signature ».

### Modifié
- Clic droit « Signer avec Rusty Seal » : entrée visible au-delà de 15 fichiers
  sélectionnés, disponible aussi sous Linux (Dolphin, Nautilus), chemin du programme remis
  à jour au démarrage (application portable).
- Recherche des mises à jour à chaque démarrage (et non plus une fois par jour).

### Corrigé
- Les signatures `.sig` faites avec un certificat RSA étaient déclarées invalides à la
  vérification (clé publique mal transmise à la bibliothèque de vérification).

## [0.5.2] - 2026-11-30

### Modifié
- Mise à jour : animation de travail pendant le téléchargement et l'installation, fenêtre maintenue ouverte (kit rusty_kit v0.6.0).

## [0.5.1] - 2026-11-30

### Corrigé
- Kit rusty_kit v0.5.1 : un fichier de réglages illisible est sauvegardé avant d'être remplacé.
- Données préservées à la mise à jour : un registre des coffres (`vaults.json`) illisible n'est plus remplacé par une liste vide ; une copie `<nom>.bak-<date>` est conservée et un avertissement s'affiche. Une entrée invalide n'enlève plus les autres.
- Écriture du coffre et du registre atomique (aucun fichier tronqué en cas de coupure) ; importer un coffre sur un fichier existant en garde d'abord une copie.

## [0.5.0] - 2026-11-29

### Modifié
- Kit Rusty Suite mis à jour en v0.5.0.
- Vérification des mises à jour sans API GitHub, au plus une fois par 24 h, avec un bouton « Vérifier maintenant » dans les Paramètres.

### Corrigé
- Le statut final des chargements (point vert ou rouge) reste visible 1 s avant de disparaître.

## [0.4.0] - 2026-11-29

### Ajouté
- Nouvelle icône de l'application (fenêtre et exécutable Windows, générée par `build.rs`).
- Réglage « Rechercher les mises à jour » dans la fenêtre Paramètres.

### Modifié
- Kit Rusty Suite mis à jour en v0.4.0.

### Corrigé
- Après une mise à jour, la nouvelle version se relance correctement (rusty_kit v0.4.0).

## [0.3.1] - 2026-11-29

### Corrigé
- Aucune fenêtre de terminal au lancement ni pour les commandes lancées en arrière-plan
  (PowerShell, reg, icacls, explorer).
- Le bouton engrenage ouvre les paramètres dans une fenêtre séparée au lieu de remplacer
  la fenêtre principale, comme le veut la charte.
- Kit rusty_kit v0.3.4 : le champ chemin ne bloque plus la sélection des autres champs.

## [0.3.0] - 2026-11-28

### Ajouté
- Nouvelle interface conforme à la charte Rusty Suite : menu latéral réductible avec
  icônes, barre d'outils, barre d'état (réseau, langues, mise à jour), notifications,
  logo animé qui suit les tâches de fond, navigation clavier (Alt+1 à Alt+5, F6, F1).
- Mise à jour automatique avec contrôle SHA-256 et retour à la version précédente si la
  nouvelle ne démarre pas.
- Instance unique : un clic droit « Signer » sur d'autres fichiers les ajoute à la
  fenêtre déjà ouverte.
- Journal de l'application avec rotation et rapport de plantage.

### Modifié
- Programme portable : données dans `rusty_seal-data` à côté de l'exécutable. Un ancien
  dossier (`%APPDATA%/rusty-suite/rusty-seal` ou `~/rusty-seal`) contenant des coffres
  reste utilisé, sans perte de données.
- Langue choisie depuis la fenêtre Langue commune (l'ancien choix est repris) ; packs mis
  à jour depuis GitHub seulement s'ils sont aussi récents que le programme.
- Textes et boutons : tirets cadratins remplacés, emoji décoratifs retirés ; les boutons à
  icône utilisent la police d'icônes de la charte.
- Un dossier `rusty_seal-data` déjà présent à côté de l'exécutable l'emporte sur l'ancien
  dossier.
- Fenêtre centrée de 560 pt de haut (écran 1080p à 150 %).

## [0.2.0] - 2026-11-28

### Modifié
- Licence : GNU GPL v3 ou ultérieure (`GPL-3.0-or-later`) à la place de PolyForm Noncommercial 1.0.0. Le programme devient un logiciel libre, utilisable par tous.

## [0.1.1] - 2026-11-27

### Corrigé
- Licence déclarée dans `Cargo.toml` : PolyForm Noncommercial 1.0.0 (comme le fichier de licence du dépôt), au lieu de MIT.

## [0.1.0] - 2026-11-26

Première release publique.

### Ajouté
- Signature de fichiers : Authenticode (PE, scripts PowerShell) et signature détachée JSON (`.sig`).
- Vérification des signatures, avec métadonnées et détails du certificat.
- Coffres-forts chiffrés (`.rsvc`) : plusieurs coffres, ajout, renommage, suppression confirmée,
  verrouillage automatique, changement de mot de passe, import / export.
- Gestion des certificats (création RSA / ECDSA / Ed25519, import / export PEM et DER).
- Profils de signature avec certificats compatibles et métadonnées.
- Signature rapide depuis le menu contextuel Windows (`--sign`), avec barre de progression.
- Journal d'audit avec contrôle d'intégrité et export JSON / CSV.
- Interface en 7 langues (EN, FR, DE, IT, CH-fr, CH-de, CH-it) intégrées au binaire ;
  le choix de langue est mémorisé ; repli automatique sur l'anglais pour toute clé manquante.
- Messages d'erreur traduits.
- Tests garantissant que toutes les langues ont les mêmes clés et que chaque clé utilisée existe.

[Non publié]: https://github.com/rusty-suite/rusty_seal/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/rusty-suite/rusty_seal/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/rusty-suite/rusty_seal/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/rusty-suite/rusty_seal/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rusty-suite/rusty_seal/releases/tag/v0.1.0
