# WIFX Voice Probe Agent

Distribution Agent uniquement, sans Controller, PostgreSQL ni credentials WIFX.

La version 0.9-030 utilise le gestionnaire 1.0.6 et PJSUA2 2.18. Deux environnements Linux natifs sont distribués avec systemd. Debian 12 AMD64 utilise Python 3.11. Debian 13 et Raspberry Pi OS 64 bits basé sur Debian 13 utilisent Python 3.13 sur ARM64. Le service Web local conserve le port 18441. La validation ARM64 sous QEMU ne couvre pas le matériel Raspberry Pi. Windows x64 suit son propre parcours EXE. L’édition 2 fournit également une image Docker Linux AMD64 à couche unique. Sur Synology Intel, cette installation exige Docker ou Container Manager, le réseau hôte et un répertoire persistant dédié à Voice Probe. Le relais de maintenance dispose de privilèges sur l’hôte et doit être réservé à son administrateur. Les essais Docker en laboratoire ne couvrent pas toutes les configurations matérielles DSM.

Les commandes d’installation du canal suivent sa version signée active. La présence d’un candidat dans cette archive n’autorise aucune promotion. Les procédures de maintenance doivent respecter le drainage des appels, la vérification des signatures et la compatibilité de retour arrière. Une preuve d’inactivité absente ou périmée suspend l’opération.

Les versions signées, leurs dépendances et les sources correspondantes sont disponibles après promotion dans le [dépôt public de l’Agent](https://github.com/reptechwifx/wifx-voiceprobe-agent). Aucune authentification GitLab n’est nécessaire. Les anciennes éditions Ubuntu restent disponibles dans leurs publications d’origine. Le canal bêta 0.9-030 ne propose aucun paquet Ubuntu. Une installation déjà en version 0.9-030 peut rester en service telle quelle.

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

Activer une fois la maintenance distante avec `sudo voiceprobe-agent enable-remote-update --strict`. Les mises à jour normales passent ensuite par **Agents → Mettre à jour** dans le Controller.

## Si le gestionnaire ne reconnaît pas l’Agent

L’ancien message « Agent historique non reconnu » peut apparaître au démarrage, après une interruption ou pendant le renouvellement de l’adresse. Relever la version et le résultat de `sudo voiceprobe-agent diagnose --strict`, vérifier l’heure, la connexion au Controller et les inscriptions SIP. Attendre une télémétrie fraîche puis relancer la demande depuis le Controller. Ne jamais effacer le fichier d’état, modifier la table des appels, forcer un arrêt ou remplacer un binaire pour contourner ce contrôle.

Le cas natif 0.9-003 nécessite une fenêtre de maintenance avec les campagnes suspendues, aucun appel entrant ou sortant et une sauvegarde vérifiée de l’installation. Utiliser le lanceur signé en mode interactif sur l’installation existante. Seuls le code historique identifié par son empreinte, son unité systemd et son processus exact sont acceptés. L’absence d’appel est contrôlée avant et après immobilisation du processus. Les mises à jour planifiées sans protocole de drainage sont refusées. Un retour à 0.9-003 utilise un adaptateur de lecture seule. Si le code, le service ou la preuve diffèrent, garder l’Agent en service et transmettre au support la version et le diagnostic expurgé pour qualifier une migration. Préserver les ACL, le stockage et les identités. Un retour incompatible avec les paramètres réseau est refusé.

Après installation : `sudo voiceprobe-agent status`, `sudo voiceprobe-agent update`, `sudo voiceprobe-agent rollback`, `sudo voiceprobe-agent diagnose`. La première installation affiche directement les identifiants sur le terminal ; les mises à jour préservent l’identité et les comptes SIP.

Le code retour protecteur par défaut ne suffit pas à conclure à un succès. Automatisation : `if sudo voiceprobe-agent update --strict; then printf 'Mise à jour vérifiée.\n'; else printf 'Échec contrôlé.\n' >&2; fi`.

Construction locale : `scripts/build-agent-binaries.py`, `scripts/prepare-agent-public-runtime.py`, puis `scripts/package-agent-release.py`. Compilation exclusivement sur Marc-Home, jamais sur une cible normale. Les clés privées de signature et les configurations installées ne font pas partie de cet export.
