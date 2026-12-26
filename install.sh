#!/bin/sh
# HTTPS bootstrap. Generated with a pinned public signing key; never source.
bootstrap_strict=0
for bootstrap_arg in "$@"; do [ "$bootstrap_arg" != --strict ] || bootstrap_strict=1; done
bootstrap_main() {
sh -s -- "$@" <<'VOICEPROBE_WORKER'
set -eu
umask 077
[ "$(id -u)" -eq 0 ] || { printf 'Exécuter avec sudo ou le compte root autorisé.\n' >&2; exit 1; }
bootstrap_base=https://raw.githubusercontent.com/reptechwifx/wifx-voiceprobe-agent/main/channel/beta
bootstrap_previous=''
bootstrap_check=0
for bootstrap_arg in "$@"; do
 if [ "$bootstrap_previous" = --backend ] && [ "$bootstrap_arg" != native ]; then
  printf 'Cette distribution est réservée aux Agents Debian natifs.\n' >&2
  exit 1
 fi
 case "$bootstrap_arg" in
  --backend=native) ;;
  --ba|--bac|--back|--backe|--backen|--ba=*|--bac=*|--back=*|--backe=*|--backen=*|--backend=*) printf 'Mode non distribué.\n' >&2; exit 1;;
  --check) bootstrap_check=1;;
 esac
 bootstrap_previous=$bootstrap_arg
done
[ "$bootstrap_previous" != --backend ] || exit 1
[ ! -f /etc.defaults/VERSION ] || { printf 'Plateforme non distribuée.\n' >&2; exit 1; }
bootstrap_cpu=$(uname -m)
case "$bootstrap_cpu" in x86_64|amd64|aarch64|arm64) ;; *) printf 'Architecture CPU non qualifiée.\n' >&2; exit 1;; esac
[ -r /etc/os-release ] || exit 1
. /etc/os-release
bootstrap_userspace=$(dpkg --print-architecture)
case "$bootstrap_cpu:$bootstrap_userspace:$ID:$VERSION_ID" in x86_64:amd64:debian:12|amd64:amd64:debian:12|aarch64:arm64:debian:13|arm64:arm64:debian:13) ;; *) printf 'OS natif non qualifié ; aucun fallback par compilation.\n' >&2; exit 1;; esac
[ -d /run/systemd/system ] || { printf 'systemd actif requis pour le mode natif.\n' >&2; exit 1; }
if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null || ! command -v curl >/dev/null; then
 [ "$bootstrap_check" -eq 0 ] || { printf 'Prérequis absents ; contrôle sans installation refusé.\n' >&2; exit 1; }
 apt-get update >/dev/null
 apt-get install -y --no-install-recommends python3 openssl ca-certificates curl >/dev/null
fi
bootstrap_temp=$(mktemp -d /tmp/voiceprobe-agent-bootstrap.XXXXXXXXXX)
trap 'rm -rf -- "$bootstrap_temp"' EXIT HUP INT TERM
cat > "$bootstrap_temp/signing.pem" <<'VOICEPROBE_PUBLIC_KEY'
-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAmmRAgw2+zh0rOo0x4GI8
O3J3v3L0iCBSQALYfI6goV/ViTif349VePMw1bOVFESgNSZ5mkr5dA5B5ljWvx8T
sIXlt35cV+LVbSrswynoa2CkoQWXGKSiPL1gNatqAJutxSH4H3JM2cZECf3B/zqv
K6hBHSJFOqip3cZ5c9r7yfdurxvQk4w6taYkMEFP44f1LEXf0qEXuuFKykUPVn8/
pdyr4Jx42HJuYFCrv1SgPNBmNH+9vY46lr03ZPEEo3cWpBPsUxHbLwLwRh3HT21U
kSEruaFk8n1so0NCZd3jJG3C5noEsXLkeUvbBDv25ZNUpuNMeaBFVOVOcVKo+PKD
o3TPfsfz58jjhEZJP6Xat8UbHn4rfMwFADxOaBhIJRaf5c95kPHI+d4fIvbjapB3
hVKAozc09Jn5Y8LaxHB9y2vhK0jNB5QSDdZRYj+KO4iCEltREy2z2q29RZURcH5U
tHU2nLcVfyFyj3e72k1P9Ie0TEub0/xp8C3vtA0eRBSSdOsoVx9g0e3IAXJCF0wG
odfsv16pwnwuo099JJusMlWJBQbHyXgkpe4c1Ic7U9j9ny/+uG4fjSEAGbeop53H
2gnlvCsuRDWlsWt/QwLhGpMipnSufOm16V6ZUTG9ex+3nCiYWBQ/ylwbFbB4SA3n
Ftfy4T+e/HQAD0lHxi8m3z8CAwEAAQ==
-----END PUBLIC KEY-----
VOICEPROBE_PUBLIC_KEY
bootstrap_artifact_base=''
bootstrap_fetch() {
 bootstrap_origin=$bootstrap_base
 case "$1" in bootstrap.manifest|bootstrap.sig|manager.manifest|manager.sig) ;; *) [ -z "$bootstrap_artifact_base" ] || bootstrap_origin=$bootstrap_artifact_base;; esac
 bootstrap_url=$bootstrap_origin/$1
 bootstrap_hops=0
 while :; do
  bootstrap_status=$(curl -q --proto '=https' --proto-redir '=https' --max-redirs 0 --fail --silent --show-error --connect-timeout 15 --max-time 600 --max-filesize "${3:-1073741824}" --dump-header "$bootstrap_temp/headers" --write-out '%{http_code}' "$bootstrap_url" -o "$2.part")
  if [ "$bootstrap_status" = 200 ]; then mv -- "$2.part" "$2"; return; fi
  case "$bootstrap_status" in 301|302|303|307|308) ;; *) printf 'Téléchargement HTTPS refusé.\n' >&2; exit 1;; esac
  [ -n "$bootstrap_artifact_base" ] && [ "$bootstrap_origin" = "$bootstrap_artifact_base" ] && [ "$bootstrap_hops" -lt 3 ] || { printf 'Redirection de distribution refusée.\n' >&2; exit 1; }
  bootstrap_next=$(awk 'tolower($1)=="location:" {$1="";sub(/^[[:space:]]+/,"");sub(/\r$/,"");value=$0} END {print value}' "$bootstrap_temp/headers")
  case "$bootstrap_next" in
   https://release-assets.githubusercontent.com/github-production-release-asset*|https://objects.githubusercontent.com/github-production-release-asset*) ;;
   *) printf 'Redirection GitHub hors périmètre refusée.\n' >&2; exit 1;;
  esac
  case "$bootstrap_next" in *' '*|*'\'*|*'#'*) printf 'URL CDN GitHub invalide.\n' >&2; exit 1;; esac
  bootstrap_url=$bootstrap_next;bootstrap_hops=$((bootstrap_hops+1))
 done
}
bootstrap_hash() {
 bootstrap_actual=$(openssl dgst -sha256 "$2")
 bootstrap_actual=${bootstrap_actual##* }
 [ "$bootstrap_actual" = "$1" ] || { printf 'SHA-256 incorrect ; aucun artefact exécuté.\n' >&2; exit 1; }
}
bootstrap_fetch bootstrap.manifest "$bootstrap_temp/bootstrap.manifest" 262144
bootstrap_fetch bootstrap.sig "$bootstrap_temp/bootstrap.sig" 512
[ "$(wc -c < "$bootstrap_temp/bootstrap.sig")" -eq 512 ] || exit 1
openssl dgst -sha256 -verify "$bootstrap_temp/signing.pem" -signature "$bootstrap_temp/bootstrap.sig" "$bootstrap_temp/bootstrap.manifest" >/dev/null
bootstrap_manager=''; bootstrap_manager_sha=''; bootstrap_schema=''; bootstrap_expires=''
bootstrap_seen=':'
while IFS='=' read -r bootstrap_key bootstrap_value; do
 case "$bootstrap_seen" in *":$bootstrap_key:"*) printf 'Clé de manifeste dupliquée.\n' >&2; exit 1;; esac
 bootstrap_seen="$bootstrap_seen$bootstrap_key:"
 case "$bootstrap_key" in
  schema) [ "$bootstrap_value" = 1 ] || exit 1; bootstrap_schema=1;;
  expires) bootstrap_expires=$bootstrap_value;;
  artifact_source)
   case "$bootstrap_base" in https://raw.githubusercontent.com/reptechwifx/wifx-voiceprobe-agent/main/channel/beta|https://raw.githubusercontent.com/reptechwifx/wifx-voiceprobe-agent/main/channel/stable) ;; *) printf 'Canal GitHub inconnu.\n' >&2; exit 1;; esac
   case "$bootstrap_value" in https://github.com/reptechwifx/wifx-voiceprobe-agent/releases/download/agent-*) ;; *) printf 'Release GitHub inconnue.\n' >&2; exit 1;; esac
   bootstrap_tag=${bootstrap_value##*/}
   [ "$bootstrap_value" = "https://github.com/reptechwifx/wifx-voiceprobe-agent/releases/download/$bootstrap_tag" ] || exit 1
   case "$bootstrap_tag" in agent-?*) ;; *) exit 1;; esac
   case "$bootstrap_tag" in *[!A-Za-z0-9_.-]*|agent-|'') exit 1;; esac
   [ "${#bootstrap_tag}" -le 106 ] || exit 1
   bootstrap_artifact_base=$bootstrap_value;;
  manager) bootstrap_manager=$bootstrap_value;; manager_sha256) bootstrap_manager_sha=$bootstrap_value;;
  *) printf 'Contrat bootstrap inconnu.\n' >&2; exit 1;;
 esac
done < "$bootstrap_temp/bootstrap.manifest"
[ "$bootstrap_schema" = 1 ] || { printf 'Schéma bootstrap absent.\n' >&2; exit 1; }
case "$bootstrap_expires" in ''|*[!0-9]*) exit 1;; esac
[ "${#bootstrap_expires}" -le 11 ] && [ "$bootstrap_expires" -gt "$(date +%s)" ] || { printf 'Manifeste bootstrap expiré.\n' >&2; exit 1; }
[ "${#bootstrap_manager_sha}" -eq 64 ] || exit 1
case "$bootstrap_manager_sha" in *[!0-9a-f]*) exit 1;; esac
case "$bootstrap_manager" in agent-manager-????????????.py) ;; *) exit 1;; esac
bootstrap_fetch manager.manifest "$bootstrap_temp/manager.manifest" 16384
bootstrap_fetch manager.sig "$bootstrap_temp/manager.sig" 512
[ "$(wc -c < "$bootstrap_temp/manager.sig")" -eq 512 ] || exit 1
openssl dgst -sha256 -verify "$bootstrap_temp/signing.pem" -signature "$bootstrap_temp/manager.sig" "$bootstrap_temp/manager.manifest" >/dev/null
bootstrap_seen=':'; bootstrap_manager_sequence=''; bootstrap_manager_revision=''; bootstrap_manager_bytes=''; bootstrap_manager_expires=''; bootstrap_manager_schema=''; bootstrap_manager_origin=''
while IFS='=' read -r bootstrap_key bootstrap_value; do
 case "$bootstrap_seen" in *":$bootstrap_key:"*) printf 'Clé de manifeste gestionnaire dupliquée.\n' >&2; exit 1;; esac
 bootstrap_seen="$bootstrap_seen$bootstrap_key:"
 case "$bootstrap_key" in
  schema) [ "$bootstrap_value" = 1 ] || exit 1; bootstrap_manager_schema=1;;
  sequence) bootstrap_manager_sequence=$bootstrap_value;; expires) bootstrap_manager_expires=$bootstrap_value;;
  source_revision) bootstrap_manager_revision=$bootstrap_value;; manager_bytes) bootstrap_manager_bytes=$bootstrap_value;;
  manager) bootstrap_manager=$bootstrap_value;; manager_sha256) bootstrap_manager_sha=$bootstrap_value;;
  artifact_source) bootstrap_manager_origin=$bootstrap_value;;
  *) printf 'Contrat gestionnaire inconnu.\n' >&2; exit 1;;
 esac
done < "$bootstrap_temp/manager.manifest"
[ "$bootstrap_manager_schema" = 1 ] || exit 1
for bootstrap_number in "$bootstrap_manager_sequence" "$bootstrap_manager_expires" "$bootstrap_manager_bytes"; do
 case "$bootstrap_number" in ''|*[!0-9]*) exit 1;; esac
 [ "${#bootstrap_number}" -le 12 ] || exit 1
done
[ "$bootstrap_manager_expires" -gt "$(date +%s)" ] && [ "$bootstrap_manager_bytes" -gt 0 ] && [ "$bootstrap_manager_bytes" -le 1048576 ] || exit 1
case "$bootstrap_manager_revision:$bootstrap_manager_sha" in *[!0-9a-f:]*) exit 1;; esac
[ "${#bootstrap_manager_revision}" -eq 40 ] && [ "${#bootstrap_manager_sha}" -eq 64 ] || exit 1
case "$bootstrap_manager" in agent-manager-????????????.py) ;; *) exit 1;; esac
case "$bootstrap_manager" in *[!a-z0-9.-]*) exit 1;; esac
bootstrap_application_origin=$bootstrap_artifact_base
if [ -n "$bootstrap_manager_origin" ]; then
 case "$bootstrap_base" in https://raw.githubusercontent.com/reptechwifx/wifx-voiceprobe-agent/main/channel/beta|https://raw.githubusercontent.com/reptechwifx/wifx-voiceprobe-agent/main/channel/stable) ;; *) exit 1;; esac
 bootstrap_tag=${bootstrap_manager_origin##*/}
 [ "$bootstrap_manager_origin" = "https://github.com/reptechwifx/wifx-voiceprobe-agent/releases/download/$bootstrap_tag" ] || exit 1
 case "$bootstrap_tag" in agent-?*) ;; *) exit 1;; esac
 case "$bootstrap_tag" in *[!A-Za-z0-9_.-]*|'') exit 1;; esac
 [ "${#bootstrap_tag}" -le 106 ] || exit 1
fi
bootstrap_artifact_base=$bootstrap_manager_origin
bootstrap_fetch "$bootstrap_manager" "$bootstrap_temp/manage.py" "$bootstrap_manager_bytes"
bootstrap_hash "$bootstrap_manager_sha" "$bootstrap_temp/manage.py"
bootstrap_artifact_base=$bootstrap_application_origin
case "${1-}" in install|update|update-manager|status|diagnose|rollback|version|help) ;; *) set -- install "$@";; esac
python3 "$bootstrap_temp/manage.py" --strict --backend native --source "$bootstrap_base" --key "$bootstrap_temp/signing.pem" "$@"
VOICEPROBE_WORKER
}
if bootstrap_main "$@"; then
 exit 0
else
 bootstrap_code=$?
 printf 'ÉCHEC CONTRÔLÉ : installation/mise à jour non vérifiée ; session conservée.\nVOICEPROBE_AGENT_RESULT=CONTROLLED_FAILURE\n' >&2
 if [ "$bootstrap_strict" -eq 1 ]; then exit "$bootstrap_code"; fi
 exit 0
fi
