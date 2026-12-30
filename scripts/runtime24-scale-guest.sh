#!/usr/bin/env bash
# Run the synthetic Maildir rehearsal inside the dedicated Alma 10.3 guest.
set -euo pipefail
umask 077
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME

workspace=/var/lib/chatmail-scale
stage_hostname=dc-stage.ansrlabs.org
private_prefix=/opt/chatmail-dovecot/2.4.5
scratch=/run/rpm-audit

reject() {
    printf 'Scale rehearsal refused: %s\n' "$1" >&2
    exit 2
}

assert_guest() {
    [[ $EUID == 0 && $(cat /etc/hostname) == "$stage_hostname" ]] ||
        reject 'requires root on the dedicated staging hostname'
    # shellcheck disable=SC1091
    source /etc/os-release
    [[ ${ID:-} == almalinux && ${VERSION_ID:-} == 10.3 ]] ||
        reject 'requires AlmaLinux 10.3'
    [[ $(systemd-detect-virt --vm) == kvm && $(getenforce) == Enforcing ]] ||
        reject 'requires a KVM guest with enforcing SELinux'
    [[ ${guest_uuid:-} =~ ^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$ ]] ||
        reject 'expected the full VM224 SMBIOS UUID'
    local actual_uuid
    actual_uuid=$(cat /sys/class/dmi/id/product_uuid)
    [[ ${actual_uuid,,} == "${guest_uuid,,}" ]] || reject 'SMBIOS UUID mismatch'
    [[ ${fingerprint:-} =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]] ||
        reject 'expected the full uppercase primary release fingerprint'
}

assert_vendor() {
    local version name actual
    case "$vendor" in
        16) version=1:2.3.21-16.el10_1.1.x86_64 ;;
        22) version=1:2.3.21-22.el10_3.x86_64 ;;
        *) reject 'select the reviewed vendor baseline 16 or 22' ;;
    esac
    for name in dovecot dovecot-pigeonhole; do
        actual=$(rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}' "$name")
        [[ $actual == "$version" ]] || reject "unexpected installed $name package"
    done
    [[ $(rpm -q --qf '%{VERSION}-%{RELEASE}.%{ARCH}' chatmail-dovecot-runtime) == 2.4.5-1.el10.x86_64 ]] ||
        reject 'unexpected installed private Dovecot package'
    [[ $(/usr/sbin/dovecot --version) == '2.3.21'* &&
       $("$private_prefix/sbin/dovecot" --version) == '2.4.5'* ]] ||
        reject 'the legacy or private executable reports an unexpected version'
    TMPDIR=$scratch rpm -V --noconfig dovecot dovecot-pigeonhole chatmail-dovecot-runtime
}

inner_run() {
    assert_guest
    [[ ${INVOCATION_ID:-} =~ ^[a-f0-9]{32}$ ]] || reject 'missing systemd service invocation'
    [[ $(cat /proc/self/cgroup) =~ (^|/)chatmail-runtime24-scale-[a-zA-Z0-9]+\.service$ ]] ||
        reject 'incorrect systemd service scope'
    [[ $(readlink /proc/self/ns/net) != "$host_netns" ]] ||
        reject 'service shares the original network namespace'
    [[ $(ip -o link show | awk -F': ' '{print $2}') == lo ]] ||
        reject 'service has a network interface besides loopback'
    [[ ,$(findmnt -rno OPTIONS -M /relay), == *,ro,* ]] ||
        reject 'Relay source was not mounted read-only'
    [[ $(findmnt -rno SOURCE -M /artifacts) != '' &&
       $(stat -c '%u:%a' /artifacts) == 0:700 ]] ||
        reject 'missing private artifact output'
    [[ ! -e /artifacts/runtime24-scale-rollback.json ]] ||
        reject 'refusing to overwrite a rehearsal receipt'
    cmp -- /artifacts/manifest.json "$workspace/signed/manifest.json"
    cmp -- /artifacts/production-size-inventory.json "$workspace/production-size-inventory.json"
    export ARTIFACT_DIR=/artifacts CHATMAIL_ISOLATED_LAB=1 CHATMAIL_ISOLATED_KVM_GUEST=1
    export CHATMAIL_RUNTIME_GUEST_UUID="$guest_uuid"
    export TMPDIR=/var/tmp
    export PYTHONPATH=/relay/chatmaild/src:/relay/cmdeploy/src
    exec /usr/bin/python3 -B /relay/scripts/runtime24-scale-rollback.py \
        --manifest /artifacts/manifest.json \
        --inventory /artifacts/production-size-inventory.json
}

if [[ ${1:-} == --inside ]]; then
    [[ $# == 5 ]] || reject 'invalid service arguments'
    guest_uuid=$2
    fingerprint=$3
    vendor=$4
    host_netns=$5
    inner_run
fi

guest_uuid=
fingerprint=
vendor=
while (($#)); do
    [[ $# -ge 2 ]] || reject 'missing option value'
    case "$1" in
        --guest-uuid) guest_uuid=$2 ;;
        --fingerprint) fingerprint=$2 ;;
        --vendor) vendor=$2 ;;
        *) reject 'expected --guest-uuid UUID --fingerprint FINGERPRINT --vendor 16|22' ;;
    esac
    shift 2
done

assert_guest
[[ -d $workspace && ! -L $workspace && $(stat -c '%u:%a' "$workspace") == 0:700 ]] ||
    reject 'expected a root-owned private scale workspace'
[[ $(realpath -e -- "$0") == "$workspace/relay/scripts/runtime24-scale-guest.sh" ]] ||
    reject 'script is outside the dedicated scale workspace'
[[ $(stat -c '%u:%a' "$scratch") == 0:700 && ! -L $scratch ]] ||
    reject 'the staging key service must prepare the RPM audit directory'
for item in relay native signed release.asc production-size-inventory.json; do
    [[ -e $workspace/$item && ! -L $workspace/$item &&
       $(stat -c %u "$workspace/$item") == 0 ]] ||
        reject "untrusted or missing stage input $item"
done
[[ $(id -u vmail) -ge 1000 ]] || reject 'missing staging vmail identity'
assert_vendor

run_dir=$(mktemp -d -- "$workspace/run.XXXXXXXX")
run_name=${run_dir##*.}
unit=chatmail-runtime24-scale-$run_name.service
printf 'Scale rehearsal output %s with unit %s\n' "$run_dir" "$unit"
printf '%s\n' "$unit" > "$run_dir/systemd-unit"
TMPDIR=$scratch /usr/bin/python3 -B "$workspace/native/scripts/sign-runtime.py" verify \
    --artifacts "$workspace/signed" --public-key "$workspace/release.asc" \
    --fingerprint "$fingerprint" > "$run_dir/runtime24-scale-signature.json"
TMPDIR=$scratch /usr/bin/python3 -B "$workspace/native/scripts/verify-runtime-payload.py" \
    installed "$workspace/signed"
cp -- "$workspace/signed/manifest.json" "$run_dir/manifest.json"
cp -- "$workspace/production-size-inventory.json" "$run_dir/production-size-inventory.json"
sha256sum -- "$run_dir/manifest.json" "$run_dir/production-size-inventory.json" \
    "$workspace/relay/scripts/runtime24-scale-rollback.py" > "$run_dir/input-sha256.txt"

for path in /artifacts /relay; do
    if [[ ! -e $path ]]; then
        install -d -m 0755 -- "$path"
    fi
    [[ -d $path && ! -L $path && $(stat -c %u "$path") == 0 &&
       $(find "$path" -mindepth 1 -maxdepth 1 -print -quit) == '' ]] ||
        reject "expected an empty guest mount point at $path"
done

host_netns=$(readlink /proc/self/ns/net)
systemd-run --unit="$unit" --wait --pipe --collect \
    --property=PrivateNetwork=yes \
    --property=PrivateTmp=yes \
    --property=PrivateDevices=yes \
    --property=ProtectSystem=strict \
    --property=ProtectHome=yes \
    --property=RestrictNamespaces=yes \
    --property=NoNewPrivileges=yes \
    --property='CapabilityBoundingSet=~CAP_SYS_ADMIN CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_PTRACE' \
    --property='InaccessiblePaths=-/var/spool/chatmail-stage -/var/spool/postfix -/var/mail -/var/spool/mail -/var/lib/chatmail-stage -/etc/chatmail-stage' \
    --property="BindReadOnlyPaths=$workspace/relay:/relay $workspace/signed/manifest.json:/artifacts/manifest.json $workspace/production-size-inventory.json:/artifacts/production-size-inventory.json" \
    --property="BindPaths=$run_dir:/artifacts" \
    --property=RuntimeMaxSec=45min \
    /usr/bin/bash /relay/scripts/runtime24-scale-guest.sh \
    --inside "$guest_uuid" "$fingerprint" "$vendor" "$host_netns" \
    2>&1 | tee -- "$run_dir/runtime24-scale-service.log"
sha256sum -c -- "$run_dir/input-sha256.txt"
assert_vendor
printf 'Scale rehearsal receipt %s/runtime24-scale-rollback.json\n' "$run_dir"
