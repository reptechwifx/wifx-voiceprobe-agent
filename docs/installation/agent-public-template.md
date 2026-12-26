# WIFX Voice Probe Agent

Distribution Agent uniquement, sans Controller, PostgreSQL ni credentials WIFX.

Le candidat 0.9-030 utilise le gestionnaire 1.0.6 et PJSUA2 2.18. Les versions et empreintes exactes sont verrouillées dans `agent/installer/compatibility.json`. L’installation native cible Ubuntu 24.04 AMD64/Python 3.12, Debian 12 AMD64/Python 3.11 et Debian 13 ARM64/Python 3.13 avec systemd. Le service Web local reste sur le port 18441. L’image Docker cible Linux AMD64. La qualification ARM64 sous QEMU ne couvre ni le matériel Raspberry Pi, ni une distribution Raspberry Pi OS spécifique, ni Docker ARM64.

Les commandes d’installation du canal suivent sa version signée active. La présence d’un candidat dans cette archive n’autorise aucune promotion. Les procédures de maintenance doivent respecter le drainage des appels, la vérification des signatures et la compatibilité de retour arrière. Une preuve d’inactivité absente ou périmée suspend l’opération.

La distribution officielle Agent est publiée dans https://github.com/reptechwifx/wifx-voiceprobe-agent ; consulter son README et son rapport de qualification pour les plateformes et commandes effectivement disponibles. Les releases comprennent manifestes signés, SHA-256, dépendances binaires et une image Docker Agent seule. Aucun compte GitLab ou token Registry client n’est requis pour la distribution HTTPS.

## Première installation et maintenance

Pour la distribution 0.9-030, télécharger les fichiers de la même release dans un répertoire privé. Vérifier l’empreinte de la clé publique par un canal WIFX indépendant avant toute élévation. Le bloc suivant contrôle la clé RSA 4096, la signature de l’inventaire et l’empreinte du lanceur. Celui-ci vérifiera ensuite le catalogue actif, sa date et les binaires à installer. Les installations existantes gardent le canal configuré.

```bash
(
  set -euo pipefail
  test "$(openssl pkey -pubin -in signing-public.pem -outform DER | sha256sum | cut -d' ' -f1)" = f65020bb2c6139ba381094533afa0a28fbf3b34f7d6203f2a140b9ce999fde55
  test "$(stat -c %s SHA256SUMS.sig)" = 512
  openssl dgst -sha256 -verify signing-public.pem -signature SHA256SUMS.sig SHA256SUMS
  awk '$2 == "install.sh" && NF == 2 { print $0; n++ } END { if (n != 1) exit 1 }' SHA256SUMS | sha256sum --check --strict -
  sudo sh ./install.sh install --strict
)
```

Activer une fois la maintenance distante avec `sudo voiceprobe-agent enable-remote-update --strict`. Pour une installation Docker gérée, le lanceur reçoit également `--backend docker` et la commande est `sudo voiceprobe-agent-docker enable-remote-update --strict`. Le relais Docker possède un accès privilégié au moteur. Conserver le répertoire de gestion sous contrôle de root. Les mises à jour normales passent ensuite par **Agents → Mettre à jour** dans le Controller.

## Si le gestionnaire ne reconnaît pas l’Agent

L’ancien message « Agent historique non reconnu » peut apparaître au démarrage, après une interruption ou pendant le renouvellement de l’adresse. Relever la version et le résultat de `sudo voiceprobe-agent diagnose --strict`, vérifier l’heure, la connexion au Controller et les inscriptions SIP. Attendre une télémétrie fraîche puis relancer la demande depuis le Controller. Ne jamais effacer le fichier d’état, modifier la table des appels, forcer un arrêt ou remplacer un binaire pour contourner ce contrôle.

Le cas natif 0.9-003 nécessite une fenêtre de maintenance avec les campagnes suspendues, aucun appel entrant ou sortant et une sauvegarde vérifiée de l’installation. Utiliser le lanceur signé en mode interactif sur l’installation existante. Seuls le code historique identifié par son empreinte, son unité systemd et son processus exact sont acceptés. L’absence d’appel est contrôlée avant et après immobilisation du processus. Les mises à jour planifiées sans protocole de drainage sont refusées. Un retour à 0.9-003 utilise un adaptateur de lecture seule. Si le code, le service ou la preuve diffèrent, garder l’Agent en service et transmettre au support la version et le diagnostic expurgé pour qualifier une migration. Préserver les ACL, le stockage et les identités. Un retour incompatible avec les paramètres réseau est refusé.

Après installation : `sudo voiceprobe-agent status`, `sudo voiceprobe-agent update`, `sudo voiceprobe-agent rollback`, `sudo voiceprobe-agent diagnose`. La première installation affiche directement les identifiants sur le terminal ; les mises à jour préservent l’identité et les comptes SIP.

Le code retour protecteur par défaut ne suffit pas à conclure à un succès. Automatisation : `if sudo voiceprobe-agent update --strict; then printf 'Mise à jour vérifiée.\n'; else printf 'Échec contrôlé.\n' >&2; fi`.

Construction locale : `scripts/build-agent-binaries.py`, `scripts/prepare-agent-public-runtime.py`, puis `scripts/package-agent-release.py`. Compilation exclusivement sur Marc-Home, jamais sur une cible normale. Les clés privées de signature et les configurations installées ne font pas partie de cet export.
