#!/usr/bin/env bash
set -euo pipefail

export ARTIFACT_DIR=/artifacts
[[ ${EUID} == 0 && ${CHATMAIL_ISOLATED_LAB:-0} == 1 ]]
[[ -f /run/.containerenv || -f /.dockerenv ]]
[[ $(ls -1 /sys/class/net) == lo ]]
: "${CHATMAIL_RUNTIME_RELEASE_KEY:?release public key required}"
: "${CHATMAIL_RUNTIME_RELEASE_FINGERPRINT:?pinned release fingerprint required}"
[[ ! -e /artifacts/runtime24-scale-rollback.json ]]

stage() {
    python3 /project/scripts/receipt.py event "$1" "$2" "${3:-}"
}
current_stage=runtime24-scale-signature
trap 'rc=$?; stage "$current_stage" fail "exit=$rc line=$LINENO"; exit "$rc"' ERR
python3 /project/scripts/sign-runtime.py verify \
    --artifacts /artifacts \
    --public-key "$CHATMAIL_RUNTIME_RELEASE_KEY" \
    --fingerprint "$CHATMAIL_RUNTIME_RELEASE_FINGERPRINT" \
    > /artifacts/runtime24-scale-signature.json
rpmkeys --import "$CHATMAIL_RUNTIME_RELEASE_KEY"
stage "$current_stage" ok 'candidate RPM verified against pinned release identity'

current_stage=runtime24-scale-install
rpm_path=$(python3 /project/scripts/verify-runtime-payload.py select /artifacts)
stock=$(sha256sum /usr/lib64/dovecot/lib20_push_notification_plugin.so)
rpm -i "$rpm_path"
python3 /project/scripts/verify-runtime-payload.py installed /artifacts
[[ $(sha256sum /usr/lib64/dovecot/lib20_push_notification_plugin.so) == "$stock" ]]
stage "$current_stage" ok 'installed verified private runtime'

current_stage=runtime24-scale-replay
inventory_args=()
if [[ -f /artifacts/production-size-inventory.json ]]; then
    inventory_args=(--inventory /artifacts/production-size-inventory.json)
fi
if [[ -n ${CHATMAIL_ROLLBACK_HEADROOM_PERCENT:-} ]]; then
    inventory_args+=(--headroom-percent "$CHATMAIL_ROLLBACK_HEADROOM_PERCENT")
fi
PYTHONPATH=/relay/chatmaild/src:/relay/cmdeploy/src python3 -B \
    /relay/scripts/runtime24-scale-rollback.py --manifest /artifacts/manifest.json "${inventory_args[@]}"
stage "$current_stage" ok 'exact recovery readback on the production-size synthetic store'

current_stage=runtime24-scale-uninstall
rpm -e chatmail-dovecot-runtime
[[ $(sha256sum /usr/lib64/dovecot/lib20_push_notification_plugin.so) == "$stock" ]]
stage "$current_stage" ok 'production distribution library bytes unchanged'
