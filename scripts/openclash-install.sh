#!/bin/sh
# Install or upgrade Concord as the OpenClash clash_meta core on OpenWrt.
#
# Target layout:
#   /etc/openclash/core/clash_meta  (binary)
#   /etc/openclash/clash            (symlink -> /etc/openclash/core/clash_meta)
#
# Safety properties:
#   - Downloads from GitHub hxzl666/concord-rust latest release by default.
#   - Verifies SHA256SUMS before executing or installing.
#   - Upgrade-only: compares the Concord version in `-v` field 3 (with
#     CONCORD_FAKE_VERSION cleared); refuses downgrade and refuses to overwrite
#     an existing binary whose `-v` field 3 cannot be parsed.
#   - Validates candidate with `-v` and `-t -d /etc/openclash` before replacing.
#   - Backs up existing clash_meta, replaces atomically on the same filesystem,
#     and rolls back automatically (zero extra space via mv) if replacement,
#     post-checks, or INT/TERM interruption fails.
#   - Does NOT restart OpenClash automatically; prints the restart command instead.
#
# Optional environment overrides:
#   CONCORD_REPO         GitHub owner/repo (default: hxzl666/concord-rust)
#   CONCORD_RELEASE_TAG  Release tag or "latest" (default: latest)
#   CONCORD_BASE_URL     Override full base URL (https:// or http://) hosting asset and SHA256SUMS
#   OPENCLASH_DIR        OpenClash home directory, absolute path (default: /etc/openclash)
#   OPENCLASH_CONFIG     Optional explicit config path passed via -f to -t
set -eu

REPO="${CONCORD_REPO:-hxzl666/concord-rust}"
TAG="${CONCORD_RELEASE_TAG:-latest}"
OPENCLASH_DIR="${OPENCLASH_DIR:-/etc/openclash}"
CONFIG_FILE="${OPENCLASH_CONFIG:-}"
TMP_BASE="${TMPDIR:-/tmp}"

NL='
'

log() {
    printf '[concord-install] %s\n' "$*"
}

die() {
    printf '[concord-install] ERROR: %s\n' "$*" >&2
    exit 1
}

has_newline() {
    case "$1" in
        *"$NL"*) return 0 ;;
        *) return 1 ;;
    esac
}

validate_repo() {
    has_newline "$1" && return 1
    case "$1" in
        ""|-*|/*|*/|*..*|*//*) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$'
}

validate_tag() {
    has_newline "$1" && return 1
    case "$1" in
        ""|-*|*..*|*/*|*\?*|*#*) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._+-]*$'
}

validate_base_url() {
    has_newline "$1" && return 1
    case "$1" in
        https://*|http://*) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *[\ \	]*|*\?*|*#*|*/../*|*/..) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^https?://([A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?|\[[0-9A-Fa-f:]+\](:[0-9]+)?)(/[^[:space:]?#]*)?$'
}

detect_arch() {
    arch_raw=$(uname -m)
    case "$arch_raw" in
        aarch64|arm64)
            printf '%s\n' "aarch64"
            ;;
        x86_64|amd64)
            printf '%s\n' "x86_64"
            ;;
        *)
            die "unsupported architecture: $arch_raw (supported: aarch64, x86_64)"
            ;;
    esac
}

download_file() {
    dl_url=$1
    dl_dest=$2
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 300 -o "$dl_dest" -- "$dl_url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$dl_dest" -- "$dl_url"
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T 30 -O "$dl_dest" -- "$dl_url"
    else
        die "no downloader found (need curl, wget, or uclient-fetch)"
    fi
}

# Extracts Concord semver X.Y.Z from the 3rd whitespace field of `<bin> -v`:
#   Mihomo Meta v1.19.0-concord-0.2.0 linux arm64 (concord v0.2.0)
parse_concord_version() {
    bin_path=$1
    if [ ! -x "$bin_path" ]; then
        return 1
    fi
    ver_out=$(CONCORD_FAKE_VERSION="" "$bin_path" -v 2>/dev/null) || return 1
    field3=$(printf '%s\n' "$ver_out" | awk 'NR==1 { print $3 }')
    case "$field3" in
        *-concord-*)
            ver_part=${field3##*-concord-}
            ;;
        *)
            return 1
            ;;
    esac
    if printf '%s\n' "$ver_part" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
        printf '%s\n' "$ver_part"
        return 0
    fi
    return 1
}

# Prints "gt", "eq", or "lt" comparing semver $1 against $2.
compare_semver() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        na = split(a, pa, ".")
        nb = split(b, pb, ".")
        if (na != 3 || nb != 3) exit 2
        for (i = 1; i <= 3; i++) {
            va = pa[i] + 0
            vb = pb[i] + 0
            if (va > vb) { print "gt"; exit 0 }
            if (va < vb) { print "lt"; exit 0 }
        }
        print "eq"
    }'
}

run_config_test() {
    bin_path=$1
    if [ -n "$CONFIG_FILE" ]; then
        "$bin_path" -t -d "$OPENCLASH_DIR" -f "$CONFIG_FILE"
    else
        "$bin_path" -t -d "$OPENCLASH_DIR"
    fi
}

TMP_DIR=""
STAGED_BIN=""
STAGED_LINK=""
BACKUP_BIN=""
BACKUP_LINK_FILE=""
OLD_LINK_TARGET=""
HAD_OLD_BIN=0
HAD_OLD_LINK=0
HAD_OLD_LINK_FILE=0
IN_REPLACE=0
BACKUP_KEEP=0

cleanup() {
    if [ -n "$STAGED_BIN" ] && { [ -e "$STAGED_BIN" ] || [ -L "$STAGED_BIN" ]; }; then
        rm -f -- "$STAGED_BIN" 2>/dev/null || true
    fi
    if [ -n "$STAGED_LINK" ] && { [ -e "$STAGED_LINK" ] || [ -L "$STAGED_LINK" ]; }; then
        rm -f -- "$STAGED_LINK" 2>/dev/null || true
    fi
    if [ "$BACKUP_KEEP" -eq 0 ]; then
        if [ -n "$BACKUP_BIN" ] && { [ -e "$BACKUP_BIN" ] || [ -L "$BACKUP_BIN" ]; }; then
            rm -f -- "$BACKUP_BIN" 2>/dev/null || true
        fi
        if [ -n "$BACKUP_LINK_FILE" ] && { [ -e "$BACKUP_LINK_FILE" ] || [ -L "$BACKUP_LINK_FILE" ]; }; then
            rm -f -- "$BACKUP_LINK_FILE" 2>/dev/null || true
        fi
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR" 2>/dev/null || true
    fi
}

rollback() {
    log "Rolling back installation..."
    if [ "$HAD_OLD_BIN" -eq 1 ] && [ -n "$BACKUP_BIN" ] && { [ -f "$BACKUP_BIN" ] || [ -L "$BACKUP_BIN" ]; }; then
        if mv -f -- "$BACKUP_BIN" "$TARGET_BIN"; then
            log "Restored previous binary from $BACKUP_BIN"
            BACKUP_BIN=""
        else
            printf '[concord-install] ERROR: failed to restore %s from %s\n' "$TARGET_BIN" "$BACKUP_BIN" >&2
        fi
    else
        rm -f -- "$TARGET_BIN" 2>/dev/null || true
    fi

    if [ "$HAD_OLD_LINK" -eq 1 ]; then
        rb_link="${OPENCLASH_DIR}/.clash.rollback.$$"
        if ln -s -- "$OLD_LINK_TARGET" "$rb_link" && mv -f -- "$rb_link" "$SYMLINK_PATH"; then
            log "Restored symlink $SYMLINK_PATH -> $OLD_LINK_TARGET"
        else
            rm -f -- "$rb_link" 2>/dev/null || true
            printf '[concord-install] ERROR: failed to restore symlink %s -> %s\n' "$SYMLINK_PATH" "$OLD_LINK_TARGET" >&2
        fi
    elif [ "$HAD_OLD_LINK_FILE" -eq 1 ] && [ -n "$BACKUP_LINK_FILE" ] && [ -f "$BACKUP_LINK_FILE" ]; then
        if mv -f -- "$BACKUP_LINK_FILE" "$SYMLINK_PATH"; then
            log "Restored previous $SYMLINK_PATH from $BACKUP_LINK_FILE"
            BACKUP_LINK_FILE=""
        else
            printf '[concord-install] ERROR: failed to restore %s from %s\n' "$SYMLINK_PATH" "$BACKUP_LINK_FILE" >&2
        fi
    else
        rm -f -- "$SYMLINK_PATH" 2>/dev/null || true
    fi
}

on_signal() {
    sig_code=$1
    set +e
    trap '' INT TERM
    trap - EXIT
    log "Interrupted (exit ${sig_code}); aborting..."
    if [ "$IN_REPLACE" -eq 1 ]; then
        IN_REPLACE=0
        rollback
    fi
    cleanup
    exit "$sig_code"
}

trap 'cleanup' EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
command -v awk >/dev/null 2>&1 || die "awk is required"
command -v mktemp >/dev/null 2>&1 || die "mktemp is required"
command -v readlink >/dev/null 2>&1 || die "readlink is required"

# Validate and normalize environment inputs.
has_newline "$OPENCLASH_DIR" && die "OPENCLASH_DIR must not contain newlines"
case "$OPENCLASH_DIR" in
    /*) ;;
    *) die "OPENCLASH_DIR must be an absolute path: $OPENCLASH_DIR" ;;
esac
while [ "$OPENCLASH_DIR" != "/" ] && [ "${OPENCLASH_DIR%/}" != "$OPENCLASH_DIR" ]; do
    OPENCLASH_DIR=${OPENCLASH_DIR%/}
done
if [ "$OPENCLASH_DIR" = "/" ]; then
    die "OPENCLASH_DIR cannot be /"
fi
case "$OPENCLASH_DIR" in
    */..|*/../*)
        die "OPENCLASH_DIR must not contain '..' segments: $OPENCLASH_DIR"
        ;;
esac

if [ -n "$CONFIG_FILE" ]; then
    has_newline "$CONFIG_FILE" && die "OPENCLASH_CONFIG must not contain newlines"
    case "$CONFIG_FILE" in
        -*) die "OPENCLASH_CONFIG must not start with '-': $CONFIG_FILE" ;;
    esac
fi

has_newline "$TMP_BASE" && die "TMPDIR must not contain newlines"
case "$TMP_BASE" in
    ""|-*) die "invalid TMPDIR: $TMP_BASE" ;;
esac
while [ "$TMP_BASE" != "/" ] && [ "${TMP_BASE%/}" != "$TMP_BASE" ]; do
    TMP_BASE=${TMP_BASE%/}
done

CORE_DIR="${OPENCLASH_DIR}/core"
TARGET_BIN="${CORE_DIR}/clash_meta"
SYMLINK_PATH="${OPENCLASH_DIR}/clash"

ARCH=$(detect_arch)
ASSET="clash_meta-${ARCH}-musl"

if [ -n "${CONCORD_BASE_URL:-}" ]; then
    validate_base_url "$CONCORD_BASE_URL" || die "invalid CONCORD_BASE_URL (must be https:// or http:// URL without whitespace, query, fragment, or '..'): $CONCORD_BASE_URL"
    case "$CONCORD_BASE_URL" in
        http://*)
            log "WARNING: using unencrypted HTTP CONCORD_BASE_URL"
            ;;
    esac
    BASE_URL="${CONCORD_BASE_URL%/}"
else
    validate_repo "$REPO" || die "invalid CONCORD_REPO (expected owner/repo): $REPO"
    validate_tag "$TAG" || die "invalid CONCORD_RELEASE_TAG: $TAG"
    if [ "$TAG" = "latest" ]; then
        BASE_URL="https://github.com/${REPO}/releases/latest/download"
    else
        BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
    fi
fi

TMP_DIR=$(mktemp -d -- "${TMP_BASE}/concord-openclash.XXXXXX")
TMP_SUMS="${TMP_DIR}/SHA256SUMS"
TMP_BIN="${TMP_DIR}/${ASSET}"

log "Downloading SHA256SUMS from ${BASE_URL}/SHA256SUMS"
download_file "${BASE_URL}/SHA256SUMS" "$TMP_SUMS" || die "failed to download SHA256SUMS"

EXPECTED_SHA=$(awk -v f="$ASSET" '$2 == f || $2 == ("*" f) { print $1; exit }' "$TMP_SUMS" | tr 'A-F' 'a-f')
if ! printf '%s\n' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
    die "SHA256SUMS does not contain a valid SHA-256 entry for ${ASSET}"
fi

log "Downloading ${ASSET} from ${BASE_URL}/${ASSET}"
download_file "${BASE_URL}/${ASSET}" "$TMP_BIN" || die "failed to download ${ASSET}"

ACTUAL_SHA=$(sha256sum -- "$TMP_BIN" | awk '{ print $1 }' | tr 'A-F' 'a-f')
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    die "SHA-256 mismatch for ${ASSET}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi
log "SHA-256 verified: ${ACTUAL_SHA}"

chmod 0755 -- "$TMP_BIN"

NEW_VER=$(parse_concord_version "$TMP_BIN") || die "candidate ${ASSET} failed -v check or has unparseable Concord version in field 3"
log "Candidate version: concord v${NEW_VER}"

if [ -e "$TARGET_BIN" ] || [ -L "$TARGET_BIN" ]; then
    OLD_VER=$(parse_concord_version "$TARGET_BIN") || die "existing ${TARGET_BIN} version could not be parsed as Concord from -v field 3; refusing to overwrite (back up or remove it manually if migrating from upstream mihomo)"
    CMP=$(compare_semver "$NEW_VER" "$OLD_VER") || die "failed to compare versions ${NEW_VER} and ${OLD_VER}"
    case "$CMP" in
        lt)
            die "refusing downgrade: installed concord v${OLD_VER} is newer than candidate v${NEW_VER}"
            ;;
        eq)
            log "Concord v${OLD_VER} is already installed at ${TARGET_BIN}; nothing to upgrade."
            exit 0
            ;;
        gt)
            log "Upgrading Concord: v${OLD_VER} -> v${NEW_VER}"
            ;;
    esac
else
    log "Fresh installation of Concord v${NEW_VER} into ${TARGET_BIN}"
fi

log "Validating configuration with candidate binary (-t -d ${OPENCLASH_DIR})..."
if ! run_config_test "$TMP_BIN"; then
    die "candidate binary failed configuration check (-t); aborting without modifying ${TARGET_BIN}"
fi

mkdir -p -- "$CORE_DIR"

TIMESTAMP="$(date +%Y%m%d%H%M%S).$$"
if [ -f "$TARGET_BIN" ] || [ -L "$TARGET_BIN" ]; then
    BACKUP_BIN="${TARGET_BIN}.bak.${TIMESTAMP}"
    cp -p -- "$TARGET_BIN" "$BACKUP_BIN" || die "failed to back up ${TARGET_BIN} to ${BACKUP_BIN}"
    HAD_OLD_BIN=1
    log "Backed up existing binary to ${BACKUP_BIN}"
fi

if [ -L "$SYMLINK_PATH" ]; then
    OLD_LINK_TARGET=$(readlink -- "$SYMLINK_PATH") || die "failed to read existing symlink ${SYMLINK_PATH}"
    HAD_OLD_LINK=1
elif [ -f "$SYMLINK_PATH" ]; then
    BACKUP_LINK_FILE="${SYMLINK_PATH}.bak.${TIMESTAMP}"
    cp -p -- "$SYMLINK_PATH" "$BACKUP_LINK_FILE" || die "failed to back up ${SYMLINK_PATH}"
    HAD_OLD_LINK_FILE=1
elif [ -d "$SYMLINK_PATH" ]; then
    die "${SYMLINK_PATH} is a directory; refusing to replace"
fi

STAGED_BIN="${CORE_DIR}/.clash_meta.new.$$"
if ! cp -p -- "$TMP_BIN" "$STAGED_BIN" || ! chmod 0755 -- "$STAGED_BIN"; then
    die "failed to stage candidate binary in ${CORE_DIR}"
fi

IN_REPLACE=1
BACKUP_KEEP=1
if ! mv -f -- "$STAGED_BIN" "$TARGET_BIN"; then
    IN_REPLACE=0
    rollback
    die "atomic replace of ${TARGET_BIN} failed"
fi
STAGED_BIN=""

STAGED_LINK="${OPENCLASH_DIR}/.clash.link.$$"
if ! ln -s -- "$TARGET_BIN" "$STAGED_LINK" || ! mv -f -- "$STAGED_LINK" "$SYMLINK_PATH"; then
    IN_REPLACE=0
    rollback
    die "failed to create symlink ${SYMLINK_PATH} -> ${TARGET_BIN}"
fi
STAGED_LINK=""

INSTALLED_VER=$(parse_concord_version "$SYMLINK_PATH" 2>/dev/null || true)
if [ "$INSTALLED_VER" != "$NEW_VER" ]; then
    IN_REPLACE=0
    rollback
    die "post-install -v check failed (expected ${NEW_VER}, got '${INSTALLED_VER}'); rolled back"
fi

if ! run_config_test "$SYMLINK_PATH"; then
    IN_REPLACE=0
    rollback
    die "post-install -t check failed; rolled back"
fi
IN_REPLACE=0

log "Successfully installed Concord v${NEW_VER}:"
log "  Binary:  ${TARGET_BIN}"
log "  Symlink: ${SYMLINK_PATH} -> ${TARGET_BIN}"
if [ -n "$BACKUP_BIN" ]; then
    log "  Backup:  ${BACKUP_BIN}"
fi
printf '\n'
printf 'OpenClash was NOT restarted. Run the following command to apply:\n'
printf '  /etc/init.d/openclash restart\n'
if [ -n "$BACKUP_BIN" ]; then
    printf '\nTo roll back manually if needed:\n'
    printf '  mv -f -- "%s" "%s" && /etc/init.d/openclash restart\n' "$BACKUP_BIN" "$TARGET_BIN"
fi
