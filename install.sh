#!/bin/sh
#
# One-line installer / updater for a toreamun/opnsense-plugins plugin on OPNsense.
#
# Takes the release GitHub marks as latest (no version to hard-code), verifies its
# maintainer signature, and installs the plugin. Run as root on the OPNsense box:
#
#   fetch -o - https://raw.githubusercontent.com/toreamun/opnsense-plugins/main/install.sh | sh
#
# Re-run the exact same command to UPDATE: it always fetches the current latest
# release and reinstalls over whatever is present (see `pkg add -f` below), so a
# fresh install and an in-place upgrade are the same one-liner. Settings live in
# config.xml and are preserved; the plugin's post-install restarts the keepers
# onto the new code.
#
# Pick a specific plugin (default: os-carp-vip-dhcp) and/or release (default:
# latest). The release is a tag like v1.3.5; "latest" is the one GitHub marks so:
#   fetch -o - .../install.sh | sh -s -- <plugin-name> [release-tag]
#   fetch -o - .../install.sh | sh -s -- os-carp-vip-dhcp v1.3.5   # pin a release
#
# By default it never hard-codes a version: the release ships a signed SHA256SUMS
# manifest (under the fixed `/releases/latest/download/` URL, or the pinned tag's
# `/releases/download/<tag>/`), and the package filename (with its version) is
# read FROM that manifest after the signature checks out.
set -e

REPO="toreamun/opnsense-plugins"
PLUGIN="${1:-os-carp-vip-dhcp}"
RELEASE="${2:-latest}"
RAW="https://raw.githubusercontent.com/${REPO}/main"

# "latest" uses GitHub's fixed latest-release URL; a tag uses its own download URL. A tag with
# characters outside a safe set is rejected before it goes into one.
case "${RELEASE}" in
    latest)
        BASE="https://github.com/${REPO}/releases/latest/download" ;;
    *[!A-Za-z0-9._-]*)
        echo "error: invalid release tag '${RELEASE}' (expected e.g. v1.3.5)" >&2
        exit 1 ;;
    *)
        BASE="https://github.com/${REPO}/releases/download/${RELEASE}" ;;
esac

if [ "$(id -u)" != "0" ]; then
    echo "error: run as root" >&2
    exit 1
fi

# The latest release needs Python 3.13, which came with OPNsense 26.1.3. Stop here, before
# a plugin that works is replaced by one that cannot start. The keepers run this python3 too.
# A pinned release is not checked.
if [ "${RELEASE}" = "latest" ] && \
        ! /usr/local/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 13))'; then
    echo "error: the latest release requires OPNsense 26.1.3 or newer." >&2
    echo "       Update OPNsense first, or pin a release that runs on this one:" >&2
    echo "       fetch -o - ${RAW}/install.sh | sh -s -- ${PLUGIN} v1.19.3" >&2
    exit 1
fi

WORK="$(mktemp -d)"
# kept.tar is there from the removal of old files until the new ones are in place, see below. -k:
# a file that the installation has put there stays.
clean_up() {
    if [ -e "${WORK}/kept.tar" ]; then tar -xkPf "${WORK}/kept.tar" 2>/dev/null || true; fi
    rm -rf "${WORK}"
}
trap clean_up EXIT
trap 'exit 1' HUP INT TERM

echo ">>> Fetching the ${RELEASE} signed manifest + maintainer key..."
if ! fetch -qo "${WORK}/SHA256SUMS" "${BASE}/SHA256SUMS"; then
    echo "error: could not fetch the manifest for release '${RELEASE}'." >&2
    echo "       Check the tag exists (e.g. v1.3.5) at" >&2
    echo "       https://github.com/${REPO}/releases" >&2
    exit 1
fi
fetch -qo "${WORK}/SHA256SUMS.sig" "${BASE}/SHA256SUMS.sig"
fetch -qo "${WORK}/release.pub" "${RAW}/keys/release.pub"

echo ">>> Verifying the manifest signature..."
openssl base64 -d -in "${WORK}/SHA256SUMS.sig" -out "${WORK}/sig.bin"
if ! openssl dgst -sha256 -verify "${WORK}/release.pub" \
        -signature "${WORK}/sig.bin" "${WORK}/SHA256SUMS" >/dev/null 2>&1; then
    echo "error: signature verification FAILED -- aborting" >&2
    exit 1
fi

# The package filename (with version) comes from the signed manifest.
pkgfile="$(awk '{print $2}' "${WORK}/SHA256SUMS" | sed 's#^\./##' | grep "^${PLUGIN}-.*\.pkg$" | head -1)"
if [ -z "${pkgfile}" ]; then
    echo "error: no '${PLUGIN}' package in the ${RELEASE} release" >&2
    exit 1
fi
echo "    package: ${pkgfile}"

echo ">>> Downloading + checksumming the package..."
fetch -qo "${WORK}/${pkgfile}" "${BASE}/${pkgfile}"
want="$(grep " \./${pkgfile}\$" "${WORK}/SHA256SUMS" | awk '{print $1}')"
got="$(sha256 -q "${WORK}/${pkgfile}")"
if [ -z "${want}" ] || [ "${want}" != "${got}" ]; then
    echo "error: checksum mismatch -- aborting" >&2
    exit 1
fi

# Note the currently-installed version (if any) so the final line can say
# "installed" vs "updated". `|| true` keeps set -e happy when it is absent.
prev="$(pkg query '%v' "${PLUGIN}" 2>/dev/null || true)"

# `pkg add -f` leaves the files that the new version no longer has, and pkg 2.3.1 (OPNsense
# 26.1) crashes on such a file when a version that has it is installed. So the plugin's files
# that no package owns are removed: the new package's before the installation, and after it
# those that only the old one had. The exit code of `pkg which` is the same when the database is
# locked, so its words decide. It says them of every file when the database is damaged, so what
# is removed before the installation is kept, and put back if that fails.
unowned() {
    while IFS= read -r path; do
        if [ -f "${path}" ] && pkg which "${path}" 2>/dev/null | grep -q 'was not found in the database'; then
            printf '%s\n' "${path}"
        fi
    done < "$1"
}

remove_all() {
    while IFS= read -r path; do
        echo "    removing ${path}: no package owns it"
        rm -f "${path}" || true
    done < "$1"
}

# A crash of pkg leaves its temporary files beside the ones it was to write, and OPNsense runs every
# file in the folder of the CARP hook, hidden ones too: an old copy of the hook would run as well.
crash_leftovers() {
    while IFS= read -r path; do
        for left in "${path%/*}/.pkgtemp.${path##*/}."*; do
            if [ -f "${left}" ]; then printf '%s\n' "${left}"; fi
        done
    done < "$1"
}

pkg query '%Fp' "${PLUGIN}" > "${WORK}/old" 2>/dev/null || true
listed=1
pkg query -F "${WORK}/${pkgfile}" '%Fp' > "${WORK}/new" 2>/dev/null || listed=0
unowned "${WORK}/new" > "${WORK}/before"
tar -cPf "${WORK}/kept.tar" -T "${WORK}/before"
remove_all "${WORK}/before"
crash_leftovers "${WORK}/new" > "${WORK}/left"
unowned "${WORK}/left" > "${WORK}/crash"
remove_all "${WORK}/crash"

if [ -n "${prev}" ]; then verb="Updating"; else verb="Installing"; fi
echo ">>> ${verb} ${PLUGIN}..."
# -f so the verified release is (re)installed even when an older/other build is
# already present -- i.e. the one-liner also upgrades.
if ! pkg add -f "${WORK}/${pkgfile}"; then
    echo "error: pkg could not install ${pkgfile}" >&2
    exit 1
fi
rm -f "${WORK}/kept.tar"
new="$(pkg query '%v' "${PLUGIN}" 2>/dev/null || true)"

# Without the whole list of the new package there is no telling which files only the old one had.
if [ "${listed}" = 1 ] && [ -s "${WORK}/new" ]; then
    grep -vxF -f "${WORK}/new" "${WORK}/old" > "${WORK}/gone" || true
    unowned "${WORK}/gone" > "${WORK}/after"
    remove_all "${WORK}/after"
fi

if [ -z "${prev}" ]; then
    detail="installed"
elif [ "${prev}" = "${new}" ]; then
    detail="reinstalled at ${new}"
else
    detail="updated ${prev} -> ${new}"
fi
echo ">>> Done. ${PLUGIN} ${detail} and signature-verified."
echo "    (os-carp-vip-dhcp: find it in the GUI under Interfaces > Virtual IPs DHCP.)"
