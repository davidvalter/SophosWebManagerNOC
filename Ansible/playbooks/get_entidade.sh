#!/usr/bin/env bash
set -euo pipefail

FW_IP="${FW_IP:-10.61.0.254}"      # lofws001brf
FW_PORTA="${FW_PORTA:-7777}"
USER_API="${USER_API:?Set USER_API}"
SENHA_API="${SENHA_API:?Set SENHA_API}"

for ent in Administrators Administrator AdministratorSettings AdminSettings AdminUser; do
  echo "=== Entidade: $ent ==="
  curl -sk --data-urlencode "reqxml=<Request APIVersion=\"2200.1\"><Login><Username>$USER_API</Username><Password>$SENHA_API</Password></Login><Get><$ent/></Get></Request>" \
    "https://$FW_IP:$FW_PORTA/webconsole/APIController" \
    | grep -oE '<Status[^>]*>[^<]*</Status>|Authentication (Successful|Failure)' | head -3 || true
done