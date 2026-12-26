# Mise à jour et reprise

## À partir de l’installateur 1.0.6

Attendre la publication du Controller puis la promotion du catalogue signé. Depuis **Agents**, choisir la sonde et demander sa mise à jour. Le relais préalablement activé attend la fin des appels. Une commande reçue ou un transfert terminé ne prouvent pas le retour en service. Vérifier la version remontée, l’adoption, HTTPS, WSS, la réponse de l’interface locale et les inscriptions SIP.

Un échec de vérification conserve le service lorsqu’il est encore actif. Le gestionnaire vérifie à nouveau les appels avant un retour arrière. Voir [installation et cas historique 0.9-003](installation/agent-public-template.md) si le statut de maintenance est absent, périmé ou incompatible. Ne jamais lever un verrou manuellement.

Sous Docker AMD64, le relais de mise à jour et le planificateur peuvent aussi avoir besoin de la nouvelle image. Seuls les auxiliaires actifs de cette instance, reconnus par le gestionnaire et rattachés à l’image précédente, sont repris. Le remplaçant attend la libération du verrou avant d’arrêter l’ancien auxiliaire. Les noms, les chemins, les montages et l’image sont vérifiés. Le service SIP et son auxiliaire réseau restent distincts. L’accès de gestion au socket Docker confère des droits étendus sur l’hôte. Protéger le répertoire de gestion et réserver cet accès à l’administrateur.

En cas d’alerte, contrôler `sudo voiceprobe-agent-docker diagnose --strict` et les journaux du relais. Une autre génération peut être normale juste après un rollback. Conserver les conteneurs non reconnus et leurs volumes. Ne pas forcer leur suppression. Une sonde non inscrite à la maintenance reste non inscrite. Une planification désactivée reste désactivée.

## Versions antérieures

Après installation : sudo voiceprobe-agent update. Contrôle seul : sudo voiceprobe-agent update --check. Rollback : sudo voiceprobe-agent rollback. En cohabitation, voiceprobe-agent-native ou voiceprobe-agent-docker choisit explicitement le mode. Ajouter --instance NOM pour une instance Docker nommée.

Les données, identité, adoption, comptes, accès et ports sont conservés. Les artefacts sont préparés/vérifiés avant arrêt ; les appels se terminent avant bascule. Un délai dépassé reporte l’opération. Aucune suspension globale des campagnes distantes n’est promise. Les sauvegardes 0700/0600 contiennent des secrets et ne doivent pas être publiées.

Après interruption, relancer la même commande. Un schéma local incompatible ou une sauvegarde corrompue bloque la reprise plutôt qu’une restauration destructive. Les mises à jour planifiées restent désactivées par défaut ; enable-schedule et disable-schedule sont des choix explicites.

Le lanceur protecteur peut retourner zéro après un échec. Pour automatiser : if sudo voiceprobe-agent update --strict; then printf 'Mise à jour vérifiée.\n'; else printf 'Échec contrôlé.\n' >&2; fi

Pour0.9-007 : Controller d’abord, Agents ensuite. Un EXE Windows020 déjà envoyé conserve son ancien moteur ; générer un nouveau modèle030 en conservant l’instance CNG autorisée. Le rollback vers003/004 est refusé tant que des rapports entrants autonomes attendent leur synchronisation. Le retour applicatif du Controller exige d’abord les anciens binaires Linux et la quarantaine des autorisations Windows ; suivre le guide privé d’exploitation.
