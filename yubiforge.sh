#!/usr/bin/env bash
# =============================================================================
# YubiForge — OpenPGP key forge for YubiKey (Debian 13 "trixie", Ubuntu 26.04 LTS)
#
# Generates a hardened OpenPGP key and provisions one or more YubiKeys:
#   - Certify-only primary key, kept offline, never written to a YubiKey;
#   - Sign / Encrypt / Authenticate subkeys, copied identically to every
#     YubiKey, so all YubiKeys are interchangeable;
#   - "setup" runs on a connected machine; generate / yubikey / restore run
#     OFFLINE; all secret material lives in a RAM-backed directory (tmpfs).
#
# Commands: guide | setup | entropy | cards | generate | audit | yubikey
#           | backup | restore | renew | rotate | revoke | wipe | status
#           | alias | workstation (daily machine, connected, public key only)
# Help:     ./yubiforge.sh --help
# =============================================================================

set -Eeuo pipefail
umask 077
shopt -s nullglob
ulimit -c 0 2>/dev/null || true   # no core dump: a crash must not write secrets to disk

readonly VERSION="1.0.2"
readonly RELEASE_DATE="2026-12-05"        # an earlier system clock is certainly wrong
SCRIPT_PATH=$(readlink -f "${BASH_SOURCE[0]}")
SCRIPT_NAME=$(basename "$SCRIPT_PATH")
readonly SCRIPT_PATH SCRIPT_NAME

# -----------------------------------------------------------------------------
# Constants
# -----------------------------------------------------------------------------
readonly FACTORY_USER_PIN="123456"
readonly FACTORY_ADMIN_PIN="12345678"
readonly YK_MIN_KDF_FIRMWARE="5.2.3"          # KDF and "cached" touch policies
readonly S2K_MAX_COUNT=65011712               # highest encodable S2K iteration count
readonly PASSPHRASE_ALPHABET="ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
readonly -a REQUIRED_PACKAGES=(gnupg gpg-agent scdaemon pcscd libccid yubikey-manager sq
                               paperkey pinentry-curses rng-tools5 coreutils iproute2 procps)
# Daily workstation: no key generation tools, a graphical pinentry (added at
# run time) and GPGME for mail clients such as Thunderbird.
readonly -a WORKSTATION_PACKAGES=(gnupg gpg-agent scdaemon pcscd libccid yubikey-manager)
MOUSE_DEVICE="${YUBIFORGE_MOUSE_DEVICE:-/dev/input/mice}"

# -----------------------------------------------------------------------------
# Command-line options (defaults)
# -----------------------------------------------------------------------------
OPT_WORKDIR="${YUBIFORGE_WORKDIR:-/dev/shm/yubiforge}"
OPT_PASSPHRASE_FILE=""
OPT_PINS_FILE=""
OPT_COUNT=""                 # number of YubiKeys to program (empty: ask)
OPT_TOUCH_POLICY=""          # off | on | fixed | cached | cached-fixed (empty: from the profile)
OPT_KDF=1
OPT_SET_RESET_CODE=0
OPT_PIN_RETRIES=""           # "PIN RESET_CODE ADMIN_PIN", e.g. "5 5 5"
OPT_DISABLE_OTP=0
OPT_SIGNATURE_PIN=""         # always | once: PIN for every signature (empty: from the profile)
OPT_DAILY_PIN=""             # operation | session: workstation PIN prompts (empty: from the profile)
OPT_PROTECTION=""            # maximum | high | standard (empty: stored profile, menu or maximum)
OPT_CARD_URL=""             # public key URL on the card (empty: none)
OPT_CARD_LANG=""            # cardholder language on the card (empty: none)
OPT_CARD_HOLDER=0           # 1: write the cardholder name and login (e-mail) on the card
OPT_DEST=""
OPT_BACKUP_PASSPHRASE_FILE=""  # backup / restore / revoke / workstation: password of the backup archive
OPT_NEW_BACKUP_PASSPHRASE=0  # backup: do not reuse the backup password of this session
OPT_FROM=""
OPT_REASON=""                # revoke / rotate: compromised | superseded | no-longer-used
OPT_YES=0
OPT_FORCE=0
OPT_ALLOW_ONLINE=0
OPT_ALLOW_SWAP=0             # offline steps: accept an active swap (refused by default)
OPT_WIPE=0                   # -y mode: allow erasing a YubiKey holding other keys
OPT_NO_INSTALL=0
OPT_RNGTEST=1
OPT_BANNER=1
OPT_YUBIKEYS=""              # planned number of YubiKeys (generate; empty: asked, 2 with -y)
OPT_SUBKEY_EXPIRE_GIVEN=0    # 1 when --expire was given
OPT_PRIMARY_EXPIRE_GIVEN=0   # 1 when --primary-expire was given
OPT_ENTROPY_BITS=256         # conservatively estimated bits to collect per source
OPT_SECRETS_SHEET=1          # yubikey: write the secrets sheet (passphrase + PINs) in RAM
OPT_ALIAS_ADD=()             # alias: addresses to add
OPT_ALIAS_REMOVE=()          # alias: addresses to revoke
OPT_GIT=0                   # workstation: configure git to sign commits and tags

# -----------------------------------------------------------------------------
# Key parameters (from the command line for "generate", from params.conf otherwise)
# -----------------------------------------------------------------------------
KEY_NAME=""
KEY_EMAIL=""
KEY_ALIASES=()
KEY_ALGO="rsa4096"           # the only algorithm (NSA CNSA 1.0); recorded in params.conf
KEY_PREFERENCES="cnsa"       # cnsa: AES-256 and SHA-512/384 only | broad: also AES-192/128 and SHA-256
KEY_SUBKEY_EXPIRE="2y"
KEY_PRIMARY_EXPIRE="5y"
KEY_FPR=""
KEY_CREATED=""             # creation date of the key (kept across renewals)
KEY_PROTECTION=""          # protection profile chosen at generation
KEY_YUBIKEY_COUNT=""       # number of YubiKeys planned at generation
KEY_OLDEST_FIRMWARE=""     # oldest YubiKey firmware seen at generation

# -----------------------------------------------------------------------------
# Secrets (memory only, never written to disk nor passed to gpg in argv)
# -----------------------------------------------------------------------------
SECRET_PASSPHRASE=""
SECRET_USER_PIN=""
SECRET_ADMIN_PIN=""
SECRET_RESET_CODE=""
SECRET_BACKUP_PASSPHRASE=""  # password of the encrypted backup archives
PASSPHRASE_ORIGIN=""         # random | typed | file (generate)

# -----------------------------------------------------------------------------
# Runtime state
# -----------------------------------------------------------------------------
CURRENT_COMMAND=""
LOG_FILE="/dev/null"
GNUPG_HOME_DIR=""
EXPORT_DIR=""
STATE_FILE=""
CARDS_LOG=""
CLEANUP_DIRS=()
BACKUP_SIGNED_WITH=""
BACKUP_DIR=""                # backup folder given by --from, or opened from an archive
CARD_SLOT_FPRS=""            # "sig enc aut" read from a card, "-" for an empty slot
PROVISIONED_COUNT=0
SESSION_SERIALS=()           # YubiKeys programmed by this run of 'yubikey'
ORIGINAL_GNUPGHOME=""        # the user's GNUPGHOME before the working directory replaces it
ENTROPY_VERDICT=""
ENTROPY_REPORT=""
ENTROPY_OK_COUNT=0
ENTROPY_WARN_COUNT=0
ENTROPY_FAIL_COUNT=0
AUDIT_REPORT=""
AUDIT_WARN_COUNT=0
AUDIT_FAIL_COUNT=0
SUMMARY_REPORT=""
SUMMARY_FAIR_COUNT=0
SUMMARY_WEAK_COUNT=0

# =============================================================================
# User interface
# =============================================================================
if [[ -t 2 ]]; then
  COLOR_RED=$'\e[31m' COLOR_GREEN=$'\e[32m' COLOR_YELLOW=$'\e[33m'
  COLOR_BLUE=$'\e[1;34m' COLOR_CYAN=$'\e[36m' COLOR_ORANGE=$'\e[38;5;208m' COLOR_RESET=$'\e[0m'
else
  COLOR_RED="" COLOR_GREEN="" COLOR_YELLOW="" COLOR_BLUE="" COLOR_CYAN="" COLOR_ORANGE="" COLOR_RESET=""
fi

ui_log()   { printf '%s\n' "$*" >>"$LOG_FILE" 2>/dev/null || true; }
ui_info()  { printf '%s[*]%s %s\n' "$COLOR_BLUE" "$COLOR_RESET" "$*" >&2; ui_log "INFO $*"; }
ui_ok()    { printf '%s[ok]%s %s\n' "$COLOR_GREEN" "$COLOR_RESET" "$*" >&2; ui_log "OK $*"; }
ui_warn()  { printf '%s[!]%s %s\n' "$COLOR_YELLOW" "$COLOR_RESET" "$*" >&2; ui_log "WARN $*"; }
# A whole line in red: a choice that is allowed but advised against.
ui_alert() { printf '%s[!!] %s%s\n' "$COLOR_RED" "$*" "$COLOR_RESET" >&2; ui_log "ALERT $*"; }
ui_die()   { printf '%s[x]%s %s\n' "$COLOR_RED" "$COLOR_RESET" "$*" >&2; ui_log "ERROR $*"; exit 1; }
ui_title() { printf '\n%s== %s ==%s\n' "$COLOR_BLUE" "$*" "$COLOR_RESET" >&2; }

ui_banner() {
  ((OPT_BANNER)) || return 0
  printf '%s' "$COLOR_CYAN" >&2
  cat >&2 <<'BANNER'

  __   __        _      _  _____
  \ \ / / _   _ | |__  (_)|  ___|  ___   _ __   __ _   ___
   \ V / | | | || '_ \ | || |_    / _ \ | '__| / _` | / _ \
    | |  | |_| || |_) || ||  _|  | (_) || |   | (_| ||  __/
    |_|   \__,_||_.__/ |_||_|     \___/ |_|    \__, | \___|
                                               |___/
BANNER
  printf '%s       -=[ OpenPGP key forge for YubiKey  ·  v%s ]=-\n\n' "$COLOR_RESET" "$VERSION" >&2
}

# Yes/no question; always "yes" in -y mode.
ui_confirm() {
  local question=$1 reply
  ((OPT_YES)) && return 0
  read -r -p "$question [y/N] " reply </dev/tty || return 1
  [[ $reply =~ ^[yY]([eE][sS])?$ ]]
}

# Yes/no question whose default (Enter) is YES: used where "yes" is the most
# secure choice (random passphrase, backup password, PINs); always "yes" with -y.
ui_confirm_default_yes() {
  local question=$1 reply
  ((OPT_YES)) && return 0
  read -r -p "$question [Y/n] " reply </dev/tty || return 1
  [[ -z $reply || $reply =~ ^[yY]([eE][sS])?$ ]]
}

# Free-text question (not bypassed by -y); prints the answer.
ui_prompt() {
  local question=$1 reply
  read -r -p "$question" reply </dev/tty || return 1
  printf '%s' "$reply"
}

ui_read_secret() {
  local prompt_text=$1 secret
  IFS= read -r -s -p "$prompt_text" secret </dev/tty
  printf '\n' >/dev/tty
  printf '%s' "$secret"
}

# Pads to a width counted in characters (not bytes).
# Clears the screen AND the terminal scrollback, where secrets would remain.
ui_clear_screen() { printf '\033[2J\033[3J\033[H' >/dev/tty; }

ui_pad() {
  local text=$1 width=$2 LC_ALL=C.UTF-8
  if ((${#text} < width)); then text+=$(printf '%*s' $((width - ${#text})) ''); fi
  printf '%s' "$text"
}

ui_progress() {
  local current=$1 total=$2 bar_width=40 filled
  filled=$((current * bar_width / total))
  printf '\r  [%s%s] %3d%%' "$(printf '%*s' "$filled" '' | tr ' ' '#')" \
    "$(printf '%*s' $((bar_width - filled)) '')" $((current * 100 / total)) >/dev/tty
}

on_error() { ui_warn "Error at line $1 (exit code $2). Log: $LOG_FILE"; }
trap 'on_error $LINENO $?' ERR

on_exit() {
  local directory
  for directory in "${CLEANUP_DIRS[@]}"; do
    [[ -d $directory ]] || continue
    gpgconf --homedir "$directory" --kill all >/dev/null 2>&1 || true
    rm -rf -- "$directory"
  done
}
trap on_exit EXIT

# =============================================================================
# Utilities
# =============================================================================
util_require_commands() {
  local command_name
  for command_name in "$@"; do
    command -v "$command_name" >/dev/null 2>&1 \
      || ui_die "Command '$command_name' not found. Run first: $SCRIPT_NAME setup"
  done
}

util_version_ge() {  # util_version_ge VERSION MINIMUM
  [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]
}

# Unbiased random string from the kernel CSPRNG. /dev/random waits until the
# CSPRNG is initialized, then never blocks (kernel >= 5.6). "tr -dc" REJECTS
# the bytes outside the alphabet instead of a modulo: every kept character
# comes from exactly one byte value, all equally likely (no modulo bias).
util_random_string() {  # util_random_string ALPHABET LENGTH
  local alphabet=$1 length=$2 pool
  pool=$(head -c 8192 /dev/random | LC_ALL=C tr -dc "$alphabet")
  ((${#pool} >= length)) || ui_die "Not enough random data to build a string"
  printf '%s' "${pool:0:length}"
}

# 6 groups of 5 characters from a 32-symbol alphabet: 150 bits.
util_generate_passphrase() {
  local group passphrase=""
  for group in 1 2 3 4 5 6; do
    passphrase+=$(util_random_string "$PASSPHRASE_ALPHABET" 5)
    if ((group < 6)); then passphrase+="-"; fi
  done
  printf '%s' "$passphrase"
}

# Why the machine counts as online: a default route, or a network interface
# (loopback excluded) that is up with carrier and has a global address: a
# LAN or Wi-Fi without default route still reaches other machines.
util_online_reason() {
  local interface_name
  if [[ -n "$(ip route show default 2>/dev/null)" || -n "$(ip -6 route show default 2>/dev/null)" ]]; then
    printf 'default route'
    return 0
  fi
  while read -r interface_name; do
    if [[ -n "$(ip -o addr show dev "$interface_name" scope global 2>/dev/null)" ]]; then
      printf 'interface %s is up with an address' "$interface_name"
      return 0
    fi
  done < <(ip -o link show 2>/dev/null | awk -F': ' '$3 ~ /state UP/ { sub(/@.*/, "", $2); print $2 }')
  return 1
}

util_is_online() { util_online_reason >/dev/null; }

# Active swap devices, zram excluded (compressed RAM: nothing reaches a disk).
# Read from /proc/swaps: 'swapon' is in /usr/sbin, outside a user's PATH on Debian.
util_swap_devices() { awk 'NR > 1 && $1 !~ /^\/dev\/zram/ { printf "%s%s", separator, $1; separator = " " }' /proc/swaps 2>/dev/null; }
util_swap_active() { [[ -n "$(util_swap_devices)" ]]; }

# Yama ptrace_scope 0 (Debian's default): any process of the same user can
# read the memory of the others (passphrase, PINs). 1 limits it to descendants.
util_ptrace_open() { [[ $(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 1) == 0 ]]; }

util_fs_type() { stat -f -c %T "$1" 2>/dev/null || echo "unknown"; }

util_now_microseconds() {
  local timestamp=$EPOCHREALTIME
  printf '%s' "${timestamp/[.,]/}"
}

util_utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# =============================================================================
# Working directory and persistent state
# =============================================================================
workdir_set_paths() {
  OPT_WORKDIR=${OPT_WORKDIR%/}
  GNUPG_HOME_DIR="$OPT_WORKDIR/gnupghome"
  EXPORT_DIR="$OPT_WORKDIR/export"
  STATE_FILE="$OPT_WORKDIR/params.conf"
  CARDS_LOG="$OPT_WORKDIR/cards.log"
  export GNUPGHOME="$GNUPG_HOME_DIR"
}

workdir_init() {
  local sub_directory fs_type
  # /dev/shm is shared by every user: never work in a directory or link prepared by someone else.
  [[ ! -L $OPT_WORKDIR ]] || ui_die "$OPT_WORKDIR is a symbolic link: refused"
  [[ ! -e $OPT_WORKDIR || -O $OPT_WORKDIR ]] || ui_die "$OPT_WORKDIR belongs to another user: refused"
  for sub_directory in gnupghome export logs tmp; do
    mkdir -p "$OPT_WORKDIR/$sub_directory"
    chmod 700 "$OPT_WORKDIR/$sub_directory"
  done
  chmod 700 "$OPT_WORKDIR"
  export TMPDIR="$OPT_WORKDIR/tmp"       # here-strings and temporary files stay in RAM
  LOG_FILE="$OPT_WORKDIR/logs/$(date +%Y%m%d-%H%M%S)-$CURRENT_COMMAND.log"
  : >"$LOG_FILE"
  fs_type=$(util_fs_type "$OPT_WORKDIR")
  if [[ $fs_type != tmpfs && $fs_type != ramfs ]]; then
    ui_warn "$OPT_WORKDIR is not in RAM ($fs_type): secrets will touch the disk."
  fi
}

workdir_has_key() { [[ -n "$(ls -A "$GNUPG_HOME_DIR" 2>/dev/null)" ]]; }

workdir_clear_key() {
  gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf -- "$GNUPG_HOME_DIR" "$EXPORT_DIR" "$STATE_FILE" "$CARDS_LOG"
  mkdir -p "$GNUPG_HOME_DIR" "$EXPORT_DIR"
  chmod 700 "$GNUPG_HOME_DIR" "$EXPORT_DIR"
}

state_write() {
  {
    printf 'NAME=%s\n' "$KEY_NAME"
    printf 'EMAIL=%s\n' "$KEY_EMAIL"
    printf 'ALIASES=%s\n' "${KEY_ALIASES[*]}"
    printf 'ALGO=%s\n' "$KEY_ALGO"
    printf 'SUBKEY_EXPIRE=%s\n' "$KEY_SUBKEY_EXPIRE"
    printf 'PRIMARY_EXPIRE=%s\n' "$KEY_PRIMARY_EXPIRE"
    printf 'PROTECTION=%s\n' "$KEY_PROTECTION"
    printf 'YUBIKEYS=%s\n' "$KEY_YUBIKEY_COUNT"
    printf 'OLDEST_FIRMWARE=%s\n' "$KEY_OLDEST_FIRMWARE"
    printf 'PREFERENCES=%s\n' "$KEY_PREFERENCES"
    printf 'FPR=%s\n' "$KEY_FPR"
    printf 'CREATED=%s\n' "${KEY_CREATED:-$(util_utc_now)}"
    printf 'UPDATED=%s\n' "$(util_utc_now)"
    printf 'GENERATOR=YubiForge %s\n' "$VERSION"
  } >"$STATE_FILE"
}

# Parsed line by line: the file is never sourced.
state_read() {  # state_read FILE
  local state_file=$1 line field value
  [[ -f $state_file ]] || ui_die "Parameter file not found: $state_file"
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line == *=* ]] || continue
    field=${line%%=*}
    value=${line#*=}
    case $field in
      NAME)           KEY_NAME=$value ;;
      EMAIL)          KEY_EMAIL=$value ;;
      ALIASES)        read -r -a KEY_ALIASES <<<"$value" ;;
      ALGO)           KEY_ALGO=$value ;;
      SUBKEY_EXPIRE)  KEY_SUBKEY_EXPIRE=$value ;;
      PRIMARY_EXPIRE) KEY_PRIMARY_EXPIRE=$value ;;
      FPR)            KEY_FPR=$value ;;
      CREATED)        KEY_CREATED=$value ;;
      PROTECTION)     KEY_PROTECTION=$value ;;
      YUBIKEYS)       KEY_YUBIKEY_COUNT=$value ;;
      OLDEST_FIRMWARE) KEY_OLDEST_FIRMWARE=$value ;;
      PREFERENCES)    KEY_PREFERENCES=$value ;;
    esac
  done <"$state_file"
  [[ $KEY_FPR =~ ^[0-9A-F]{40}$ ]] || ui_die "Invalid fingerprint in $state_file"
}

state_load() {
  if ! workdir_has_key || [[ ! -f $STATE_FILE ]]; then
    ui_die "No key in $OPT_WORKDIR. Run 'generate' or 'restore' first."
  fi
  state_read "$STATE_FILE"
}

# Offline steps refuse to run on a connected machine unless explicitly allowed.
# Disconnects with NetworkManager: "networking off" stops every connection it
# manages and "radio all off" turns Wi-Fi / WWAN off; NetworkManager stores
# both states, so they are kept after a reboot. Returns 0 once offline.
network_disconnect() {
  local wait_seconds
  # shellcheck disable=SC2024  # the log belongs to the user: only nmcli runs with sudo
  nmcli networking off >>"$LOG_FILE" 2>&1 || sudo nmcli networking off >>"$LOG_FILE" 2>&1 \
    || ui_warn "nmcli networking off failed (see $LOG_FILE)"
  # shellcheck disable=SC2024  # same as above
  nmcli radio all off >>"$LOG_FILE" 2>&1 || sudo nmcli radio all off >>"$LOG_FILE" 2>&1 || true
  for wait_seconds in 1 2 3 4 5 6 7 8 9 10; do
    util_is_online || break
    sleep 1
  done
  ui_log "network_disconnect: waited ${wait_seconds}s"
  if util_is_online; then
    ui_warn "Still online ($(util_online_reason)): an interface NetworkManager does not manage? Unplug its cable."
    return 1
  fi
  ui_ok "Offline: NetworkManager networking and radios off (kept after a reboot)."
  ui_info "To reconnect later, for 'setup' or the daily use: nmcli networking on && nmcli radio all on"
}

guard_offline() {
  if ((!OPT_ALLOW_ONLINE)) && util_is_online; then
    ui_warn "The machine seems to be online ($(util_online_reason))."
    ((OPT_YES)) && ui_die "Machine is online: disconnect the network (e.g. nmcli networking off && nmcli radio all off), or pass --allow-online explicitly."
    if command -v nmcli >/dev/null \
      && ui_confirm_default_yes "Disconnect now with NetworkManager ('nmcli networking off' + 'nmcli radio all off', kept after a reboot)?"; then
      network_disconnect || true
    fi
    if util_is_online; then
      ui_confirm "Continue anyway? (not recommended)" \
        || ui_die "Aborted. Disconnect the network (cable AND Wi-Fi) or use --allow-online."
    fi
  fi
  if util_swap_active; then
    if ((OPT_ALLOW_SWAP)); then
      ui_warn "Swap is enabled ($(util_swap_devices)): secrets could be written to disk (--allow-swap)."
    else
      ui_die "Swap is enabled ($(util_swap_devices)): the RAM working directory and the secrets could be written to disk. Disable it first (sudo swapoff -a), or pass --allow-swap."
    fi
  fi
  return 0
}

# =============================================================================
# Hardened GnuPG configuration
# =============================================================================
gpgconf_hardened_content() {
  local cipher_list="AES256" digest_list="SHA512 SHA384"
  if [[ $KEY_PREFERENCES == broad ]]; then cipher_list="AES256 AES192 AES" digest_list="SHA512 SHA384 SHA256"; fi
  cat <<CONF
# Hardened gpg.conf — YubiForge $VERSION
#
# --- Algorithms -----------------------------------------------------------
# Preferences published in the key and used locally. No AEAD/OCB (GnuPG 2.4
# LibrePGP-only format): readable by every OpenPGP implementation.
# Profile "$KEY_PREFERENCES": "cnsa" keeps AES-256 and SHA-512/384 only (NSA CNSA
# 1.0 and 2.0); "broad" (--no-cnsa) also accepts AES-192/128 and SHA-256.
personal-cipher-preferences $cipher_list
personal-digest-preferences $digest_list
personal-compress-preferences ZLIB BZIP2 ZIP Uncompressed
default-preference-list $digest_list $cipher_list ZLIB BZIP2 ZIP Uncompressed
default-new-key-algo rsa4096/cert,sign+rsa4096/encr
# Digest for certifications and self-signatures
cert-digest-algo SHA512
# Symmetric protection: iterated+salted S2K, SHA-512, AES-256, max iterations
s2k-mode 3
s2k-cipher-algo AES256
s2k-digest-algo SHA512
s2k-count $S2K_MAX_COUNT
# Reject SHA-1 based signatures
weak-digest SHA1
#
# --- Checks ---------------------------------------------------------------
# Require cross-certification of signing subkeys (prevents subkey theft)
require-cross-certification
# Refuse to run without secure memory
require-secmem
# Never cache symmetric passphrases
no-symkey-cache
#
# --- Information leaks ----------------------------------------------------
no-comments
no-emit-version
no-greeting
# Hide recipient key IDs (privacy; decryption then has to try every key):
#throw-keyids
#
# --- Network: no automatic key retrieval ------------------------------------
no-auto-key-retrieve
auto-key-locate local
keyserver-options no-honor-keyserver-url include-revoked
#
# --- Display --------------------------------------------------------------
charset utf-8
keyid-format 0xlong
with-fingerprint
with-subkey-fingerprint
list-options show-uid-validity
verify-options show-uid-validity
armor
CONF
}

gpgconf_scdaemon_content() {
  cat <<'CONF'
# Use pcscd (shared access) so that ykman and GnuPG can coexist.
disable-ccid
pcsc-shared
CONF
}

# Offline generation environment.
gpgconf_write_generation() {  # gpgconf_write_generation DIRECTORY
  local directory=$1
  gpgconf_hardened_content >"$directory/gpg.conf"
  cat >"$directory/gpg-agent.conf" <<CONF
# gpg-agent.conf — YubiForge $VERSION generation environment
# Very short cache: the passphrase does not linger in the agent.
default-cache-ttl 60
max-cache-ttl 120
# Maximum iterations for secret key protection
s2k-count $S2K_MAX_COUNT
# Do not let external password managers store the passphrase
no-allow-external-cache
CONF
  gpgconf_scdaemon_content >"$directory/scdaemon.conf"
  chmod 600 "$directory"/*.conf
}

# Daily workstation where the subkeys live on the YubiKey.
gpgconf_write_daily() {  # gpgconf_write_daily DIRECTORY
  local directory=$1
  mkdir -p "$directory"
  gpgconf_hardened_content >"$directory/gpg.conf"
  cat >"$directory/gpg-agent.conf" <<'CONF'
# gpg-agent.conf — daily workstation (YubiKey)
# Use the YubiKey Authenticate subkey as an SSH key
enable-ssh-support
default-cache-ttl 600
max-cache-ttl 7200
no-allow-external-cache
# Uncomment to force a text-mode pinentry:
#pinentry-program /usr/bin/pinentry-curses
CONF
  if [[ $OPT_DAILY_PIN == operation ]]; then
    cat >"$directory/scdaemon.conf" <<'CONF'
# PIN asked for EVERY card operation (signature, decryption, SSH): in shared
# mode scdaemon does not keep the card's PIN verification between operations.
# Shared mode also lets ykman use the YubiKey while gpg-agent is running.
disable-ccid
pcsc-shared
CONF
  else
    cat >"$directory/scdaemon.conf" <<'CONF'
# PIN asked once per session (until the YubiKey is unplugged or scdaemon
# restarts). If ykman cannot reach the YubiKey, release it: gpgconf --kill scdaemon
disable-ccid
CONF
  fi
  cat >"$directory/README.txt" <<'TEXT'
Configuration for the daily workstation:
  install -m 700 -d ~/.gnupg && cp gpg.conf gpg-agent.conf scdaemon.conf ~/.gnupg/
  sudo apt install gnupg scdaemon pcscd
  gpg --import ../keys/public-key.asc && gpg --card-status
SSH: add to ~/.bashrc
  export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket); gpgconf --launch gpg-agent
When switching between YubiKeys holding the same subkeys:
  gpg-connect-agent "scd serialno" "learn --force" /bye
Over SSH (or any non-active session), Debian's polkit policy hides the
YubiKey from pcscd; allow your user with a rule such as the one installed
by "yubiforge.sh setup" in /etc/polkit-1/rules.d/50-yubiforge-pcsc.rules.
PIN prompts (see scdaemon.conf): with "pcsc-shared" the PIN is asked for
every signature, decryption and SSH authentication; without it, once per
session. The YubiKey's own signature PIN policy ("ykman openpgp info") can
additionally require the PIN for every signature on any workstation.
Encryption and signature verification only use the public key: no PIN.
TEXT
}

# =============================================================================
# Input validation
# =============================================================================
validate_email() { [[ $1 =~ ^[^@[:space:]\<\>\"\(\)]+@[^@[:space:]\<\>\"\(\)]+\.[^@[:space:]\<\>\"\(\)]+$ ]]; }
validate_duration() { [[ $1 =~ ^(never|[0-9]+[dwmy]?)$ ]]; }

validate_key_parameters() {
  local alias_address alias_index other_index
  [[ -n $KEY_NAME ]]  || ui_die "--name is required"
  [[ -n $KEY_EMAIL ]] || ui_die "--email is required"
  [[ $KEY_NAME != *[\<\>\(\)@]* ]] || ui_die "The name must not contain <, >, (, ) or @ (no comment in the UID)"
  validate_email "$KEY_EMAIL" || ui_die "Invalid address: $KEY_EMAIL"
  for alias_address in "${KEY_ALIASES[@]}"; do
    validate_email "$alias_address" || ui_die "Invalid alias: $alias_address"
    [[ ${alias_address,,} != "${KEY_EMAIL,,}" ]] || ui_die "Alias $alias_address is the primary address"
  done
  for alias_index in "${!KEY_ALIASES[@]}"; do
    for other_index in "${!KEY_ALIASES[@]}"; do
      if ((alias_index < other_index)) && [[ ${KEY_ALIASES[alias_index],,} == "${KEY_ALIASES[other_index],,}" ]]; then
        ui_die "Duplicate alias: ${KEY_ALIASES[alias_index]}"
      fi
    done
  done
  validate_duration "$KEY_SUBKEY_EXPIRE"  || ui_die "Invalid --expire: $KEY_SUBKEY_EXPIRE"
  validate_duration "$KEY_PRIMARY_EXPIRE" || ui_die "Invalid --primary-expire: $KEY_PRIMARY_EXPIRE"
  if [[ $KEY_SUBKEY_EXPIRE == never ]]; then
    ui_warn "Subkeys without expiration: not recommended (1 to 2 years advised)"
  fi
  return 0
}

# =============================================================================
# Passphrase and PINs
# =============================================================================
secret_load_passphrase_file() {
  [[ -f $OPT_PASSPHRASE_FILE ]] || ui_die "File not found: $OPT_PASSPHRASE_FILE"
  IFS= read -r SECRET_PASSPHRASE <"$OPT_PASSPHRASE_FILE" || true
  [[ -n $SECRET_PASSPHRASE ]] || ui_die "Empty passphrase in $OPT_PASSPHRASE_FILE"
}

secret_new_passphrase() {
  local confirmation
  if [[ -n $OPT_PASSPHRASE_FILE ]]; then secret_load_passphrase_file; PASSPHRASE_ORIGIN="file"; return 0; fi
  if ui_confirm_default_yes "Generate a random passphrase (150 bits, recommended)?"; then
    PASSPHRASE_ORIGIN=random
    SECRET_PASSPHRASE=$(util_generate_passphrase)
    printf '\n  Key passphrase:  %s%s%s\n\n' "$COLOR_GREEN" "$SECRET_PASSPHRASE" "$COLOR_RESET" >/dev/tty
    printf '  Write it down on paper NOW (it is not stored anywhere).\n' >/dev/tty
    while :; do
      confirmation=$(ui_read_secret "  Type it again to confirm: ")
      [[ $confirmation == "$SECRET_PASSPHRASE" ]] && break
      ui_warn "Does not match, try again."
    done
    ui_clear_screen
  else
    PASSPHRASE_ORIGIN=typed
    ui_info "Choose it long and unpredictable (e.g. 6 or more random words): it alone protects keys/paperkey.txt."
    while :; do
      SECRET_PASSPHRASE=$(ui_read_secret "Passphrase (at least 20 characters): ")
      if ((${#SECRET_PASSPHRASE} < 20)); then ui_warn "Too short."; continue; fi
      confirmation=$(ui_read_secret "Confirm: ")
      [[ $confirmation == "$SECRET_PASSPHRASE" ]] && break
      ui_warn "Does not match."
    done
  fi
}

secret_ask_passphrase() {
  if [[ -n $OPT_PASSPHRASE_FILE ]]; then secret_load_passphrase_file; return 0; fi
  SECRET_PASSPHRASE=$(ui_read_secret "Passphrase for key $KEY_FPR: ")
}

# Proves the passphrase by unlocking the secret keys for an export (output
# discarded). Unlike a test signature, this works whatever the validity of
# the subkeys: renewing an already expired key, or after a rotation.
secret_verify_passphrase() {
  gpg_with_passphrase --export-secret-keys "$KEY_FPR" >/dev/null 2>>"$LOG_FILE" \
    || ui_die "Wrong passphrase"
  gpgconf --kill gpg-agent
  ui_ok "Passphrase verified"
}

secret_read_pins_file() {
  local line field value
  [[ -f $OPT_PINS_FILE ]] || ui_die "File not found: $OPT_PINS_FILE"
  while IFS= read -r line || [[ -n $line ]]; do
    field=${line%%=*}
    value=${line#*=}
    case $field in
      USER_PIN)   SECRET_USER_PIN=$value ;;
      ADMIN_PIN)  SECRET_ADMIN_PIN=$value ;;
      RESET_CODE) SECRET_RESET_CODE=$value ;;
    esac
  done <"$OPT_PINS_FILE"
}

# systemd-logind (RemoveIPC=yes, the default on Debian and Ubuntu) erases the
# user's files in /dev/shm a few seconds after their last session ends.
util_logout_erases_workdir() {
  [[ $OPT_WORKDIR == /dev/shm/* ]] || return 1
  command -v systemd-analyze >/dev/null || return 1
  ! systemd-analyze cat-config systemd/logind.conf 2>/dev/null | grep -qE '^[[:space:]]*RemoveIPC[[:space:]]*=[[:space:]]*(no|false|0)'
}

ui_logout_warning() {
  if util_logout_erases_workdir; then
    ui_warn "Do not log out before the backup is done: the system erases $OPT_WORKDIR at logout."
  fi
}

# Secrets sheet: passphrase and PINs of this 'yubikey' run in one text file,
# in the working directory (RAM). Never copied by 'backup' (the backup holds
# the secret key protected by this passphrase); erased by 'wipe'.
secret_write_sheet() {
  local sheet_file
  sheet_file="$OPT_WORKDIR/secrets-${KEY_FPR: -16}-$(date +%Y%m%d-%H%M%S).txt"
  {
    printf 'YubiForge %s - SECRETS SHEET - %s\n' "$VERSION" "$(util_utc_now)"
    printf 'Keep it APART from the backup: together they give full use of the key.\n\n'
    printf 'Key            : %s <%s>\n' "$KEY_NAME" "$KEY_EMAIL"
    printf 'Fingerprint    : %s\n' "$KEY_FPR"
    printf 'Key passphrase : %s\n' "$SECRET_PASSPHRASE"
    printf '                 (restore, renew, rotate, programming a YubiKey)\n\n'
    printf 'YubiKeys programmed in this session (serial numbers): %s\n' "${SESSION_SERIALS[*]}"
    printf 'User PIN       : %s\n' "$SECRET_USER_PIN"
    printf '                 (daily use: signature, decryption, SSH)\n'
    printf 'Admin PIN      : %s\n' "$SECRET_ADMIN_PIN"
    printf '                 (unblocks the user PIN, changes card settings)\n'
    if ((OPT_SET_RESET_CODE)); then
      printf 'Reset code     : %s\n' "$SECRET_RESET_CODE"
      printf '                 (unblocks the user PIN, without the admin PIN)\n'
    fi
    if [[ -s $(backup_password_file) ]]; then
      printf 'Backup password: %s\n' "$(head -n1 "$(backup_password_file)")"
      printf '                 (opens the archives yubiforge-backup-*%s)\n' "$BACKUP_ARCHIVE_SUFFIX"
    fi
    printf '\nYubiKeys programmed in another session have the PINs of that session.\n'
    printf 'Copy this sheet by hand, or onto a SECOND encrypted medium kept in another\n'
    printf 'place than the backup; then "%s wipe" erases it from this machine.\n' "$SCRIPT_NAME"
    printf 'Printing it writes a copy to the print spool (/var/spool/cups) and often\n'
    printf 'to the printer memory: if you print, empty them afterwards.\n'
    printf '\nBefore using a backup, check that it comes from this key:\n'
    printf '  gpg --verify SHA256SUMS.sig SHA256SUMS   (in the opened backup folder,\n'
    printf '  after importing keys/public-key.asc): "Good signature" and the primary\n'
    printf '  key fingerprint above.\n'

  } >"$sheet_file"
  chmod 600 "$sheet_file"
  ui_ok "Secrets sheet (passphrase and PINs): $sheet_file"
  ui_warn "Print it or copy it to a SECOND encrypted medium, never next to the backup: 'backup' does not copy it."
}

secret_type_twice() {  # secret_type_twice LABEL -> prints the secret
  local label=$1 first_entry second_entry
  first_entry=$(ui_read_secret "$label: ")
  second_entry=$(ui_read_secret "Confirm: ")
  [[ $first_entry == "$second_entry" ]] || ui_die "Entries do not match"
  printf '%s' "$first_entry"
}

# A user PIN that is too easy to guess in 3 tries: one repeated character,
# or a run of consecutive digits (123456, 87654321...).
secret_pin_is_trivial() {  # secret_pin_is_trivial PIN
  local pin=$1
  [[ $pin =~ ^(.)\1+$ ]] && return 0
  [[ $pin =~ ^[0-9]+$ ]] || return 1
  [[ 01234567890123456789 == *"$pin"* || 98765432109876543210 == *"$pin"* ]]
}

# One secret: random digits by default (Enter), or typed twice by the user.
# RANDOM_KIND: "digits:N" (N random digits) or "150bits" (same format as the
# random key passphrase: 6 groups of 5 characters from 32 symbols).
secret_choose_pin() {  # secret_choose_pin LABEL RANDOM_KIND MINIMUM_LENGTH -> prints the PIN
  local label=$1 random_kind=$2 minimum_length=$3 typed description
  if [[ $random_kind == 150bits ]]; then description="150 bits, XXXXX-XXXXX-..."; else description="${random_kind#digits:} digits"; fi
  if ui_confirm_default_yes "Generate a random $label ($description)?"; then
    if [[ $random_kind == 150bits ]]; then util_generate_passphrase; return 0; fi
    # A random user PIN that happens to be trivial (00000000, 12345678...) is drawn again.
    while :; do
      typed=$(util_random_string 0-9 "${random_kind#digits:}")
      [[ $label == "user PIN" ]] && secret_pin_is_trivial "$typed" && continue
      break
    done
    printf '%s' "$typed"
    return 0
  fi
  while :; do
    typed=$(ui_read_secret "$label ($minimum_length to 127 characters): ")
    if ((${#typed} < minimum_length || ${#typed} > 127)); then ui_warn "$label: $minimum_length to 127 characters."; continue; fi
    if [[ $label == "user PIN" ]] && secret_pin_is_trivial "$typed"; then ui_warn "Too easy to guess: choose another one."; continue; fi
    [[ $typed == "$(ui_read_secret "Confirm: ")" ]] && break
    ui_warn "Entries do not match."
  done
  printf '%s' "$typed"
}

# User PIN, admin PIN and (with --reset-code) reset code: each one from
# --pins-file when given there, otherwise random (default) or typed.
secret_ask_pins() {
  if [[ -n $OPT_PINS_FILE ]]; then secret_read_pins_file; fi
  if [[ -z $SECRET_USER_PIN || -z $SECRET_ADMIN_PIN || (OPT_SET_RESET_CODE -eq 1 && -z $SECRET_RESET_CODE) ]]; then
    {
      printf '\n  PINs. User PIN (daily use): random digits are the recommended compromise:\n'
      printf '  the YubiKey blocks it after 3 wrong tries, so 8 random digits leave 3\n'
      printf '  chances in 100 million, and digits are easy to type (keypad, phone over NFC).\n'
      printf '  Admin PIN and reset code (rarely typed): random ones have 150 bits, like the\n'
      printf '  key passphrase, so they would resist even if the try counter were bypassed.\n'
      printf '  Each one is chosen separately: answer "n" to type your own (any characters;\n'
      printf '  user PIN 6 to 127, admin PIN 8 to 127). Random ones go on the secrets sheet.\n\n'
    } >&2
  fi
  if [[ -z $SECRET_USER_PIN ]]; then SECRET_USER_PIN=$(secret_choose_pin "user PIN" digits:8 6); fi
  if [[ -z $SECRET_ADMIN_PIN ]]; then SECRET_ADMIN_PIN=$(secret_choose_pin "admin PIN" 150bits 8); fi
  if ((OPT_SET_RESET_CODE)) && [[ -z $SECRET_RESET_CODE ]]; then SECRET_RESET_CODE=$(secret_choose_pin "reset code" 150bits 8); fi
  ((${#SECRET_USER_PIN} >= 6 && ${#SECRET_USER_PIN} <= 127))   || ui_die "User PIN: 6 to 127 characters"
  ((${#SECRET_ADMIN_PIN} >= 8 && ${#SECRET_ADMIN_PIN} <= 127)) || ui_die "Admin PIN: 8 to 127 characters"
  [[ $SECRET_USER_PIN != "$FACTORY_USER_PIN" && $SECRET_ADMIN_PIN != "$FACTORY_ADMIN_PIN" ]] \
    || ui_die "Factory default PINs are not allowed"
  [[ $SECRET_USER_PIN != "$SECRET_ADMIN_PIN" ]] || ui_die "User PIN and admin PIN must differ"
  secret_pin_is_trivial "$SECRET_USER_PIN" && ui_die "Trivial user PIN"
  if ((OPT_SET_RESET_CODE)) && ((${#SECRET_RESET_CODE} < 8)); then
    ui_die "Reset code: at least 8 characters"
  fi
  return 0
}

# =============================================================================
# GnuPG helpers
# =============================================================================
# gpg with the passphrase on file descriptor 3 (never on disk, never in argv).
gpg_with_passphrase() {
  gpg --batch --pinentry-mode loopback --passphrase-fd 3 "$@" 3< <(printf '%s' "$SECRET_PASSPHRASE")
}

# gpg always exports secret keys with AES-128 + SHA-1 S2K (not configurable):
# an AES-256 / SHA-512 S2K envelope (maximum iterations) is added on top.
gpg_symmetric_wrap() {  # stdin -> OUTPUT_FILE
  local output_file=$1
  gpg_with_passphrase --yes --symmetric --armor --cipher-algo AES256 --s2k-mode 3 \
    --s2k-cipher-algo AES256 --s2k-digest-algo SHA512 --s2k-count "$S2K_MAX_COUNT" \
    --compress-algo none --output "$output_file" 2>>"$LOG_FILE"
}

# One line per subkey: "index capabilities validity created fingerprint keygrip secret_flag"
gpg_subkey_table() {
  gpg --with-colons --with-keygrip --list-secret-keys "$KEY_FPR" 2>/dev/null | awk -F: '
    $1 == "sec" { in_subkey = 0 }
    $1 == "ssb" {
      subkey_index++; in_subkey = 1
      capabilities = $12; validity = ($2 == "" ? "-" : $2); created = $6
      secret_flag = ($15 == "" ? "-" : $15)
      next
    }
    $1 == "fpr" && in_subkey { subkey_fpr = $10 }
    $1 == "grp" && in_subkey {
      print subkey_index, capabilities, validity, created, subkey_fpr, $10, secret_flag
    }'
}

# Most recent valid subkey, with its secret part, having CAPABILITY (s | e | a),
# from a gpg_subkey_table listing on stdin.
gpg_subkey_pick() {  # gpg_subkey_pick CAPABILITY < table
  awk -v wanted="$1" '
    index($2, wanted) && $3 !~ /^[erdi]$/ && $7 == "+" {
      if ($4 > newest_created) { newest_created = $4; newest_line = $0 }
    }
    END { if (newest_line != "") print newest_line }'
}

gpg_subkey_line() { gpg_subkey_table | gpg_subkey_pick "$1"; }  # gpg_subkey_line CAPABILITY

gpg_subkey_fpr() { gpg_subkey_line "$1" | awk '{print $5}'; }

# Expected fingerprints on a card for the working key: "sig enc aut" (one gpg call).
gpg_expected_card_fprs() {
  local table
  table=$(gpg_subkey_table)
  printf '%s %s %s' "$(gpg_subkey_pick s <<<"$table" | awk '{print $5}')" \
    "$(gpg_subkey_pick e <<<"$table" | awk '{print $5}')" "$(gpg_subkey_pick a <<<"$table" | awk '{print $5}')"
}

# Builds one line of an answer specification for gpg_drive.
gpg_answer() { printf '%s\t%s\n' "$1" "$2"; }

# Drives gpg --card-edit / --edit-key / --gen-revoke through --command-fd and --status-fd.
#   gpg_drive ANSWER_SPEC DEFAULT_HIDDEN_ANSWER GPG_ARGS...
#   ANSWER_SPEC: lines "prompt_keyword<TAB>answer", consumed in order per keyword.
#   Unlisted prompts: "*.prompt" -> quit, yes/no -> no, hidden -> DEFAULT_HIDDEN_ANSWER.
gpg_drive() {
  local answer_spec=$1 default_hidden_answer=$2
  shift 2
  local -a spec_keywords=() spec_answers=() spec_used=()
  local keyword answer line prompt_type index found prompt_count=0 failed=0 hidden_defaults=0
  local read_fd write_fd gpg_pid

  while IFS=$'\t' read -r keyword answer; do
    [[ -n $keyword ]] || continue
    spec_keywords+=("$keyword")
    spec_answers+=("$answer")
    spec_used+=(0)
  done <<<"$answer_spec"

  coproc GPG_COPROC { exec gpg --no-tty --command-fd 0 --status-fd 1 --pinentry-mode loopback "$@" 2>>"$LOG_FILE"; }
  gpg_pid=$GPG_COPROC_PID
  exec {read_fd}<&"${GPG_COPROC[0]}" {write_fd}>&"${GPG_COPROC[1]}"

  while IFS= read -r line <&"$read_fd"; do
    case $line in
      "[GNUPG:] GET_LINE "* | "[GNUPG:] GET_BOOL "* | "[GNUPG:] GET_HIDDEN "*)
        prompt_type=${line#"[GNUPG:] "}
        keyword=${prompt_type#* }
        prompt_type=${prompt_type%% *}
        prompt_count=$((prompt_count + 1))
        # After a failure, a secret is never sent again: each wrong PIN costs a try.
        if [[ $prompt_type == GET_HIDDEN ]] && ((failed)); then
          kill "$gpg_pid" 2>/dev/null || true
          ui_log "gpg_drive: secret asked again after a failure: stopped"
          break
        fi
        if ((prompt_count > 200)); then
          kill "$gpg_pid" 2>/dev/null || true
          failed=1
          ui_log "gpg_drive: too many prompts"
          break
        fi
        found=0
        answer=""
        for index in "${!spec_keywords[@]}"; do
          if [[ ${spec_used[index]} == 0 && ${spec_keywords[index]} == "$keyword" ]]; then
            answer=${spec_answers[index]}
            spec_used[index]=1
            found=1
            break
          fi
        done
        if ((!found)); then
          case $prompt_type in
            GET_HIDDEN)
              hidden_defaults=$((hidden_defaults + 1))
              if [[ -z $default_hidden_answer ]] || ((hidden_defaults > 3)); then
                kill "$gpg_pid" 2>/dev/null || true
                failed=1
                ui_log "gpg_drive: unexpected secret prompt $keyword: stopped"
                break
              fi
              answer=$default_hidden_answer ;;
            GET_BOOL)
              answer="n" ;;
            GET_LINE)
              if [[ $keyword == *.prompt ]]; then
                answer="quit"
              else
                failed=1
                ui_log "gpg_drive: unexpected prompt $keyword"
              fi ;;
          esac
        fi
        if [[ $prompt_type == GET_HIDDEN ]]; then ui_log "gpg_drive: $keyword -> ********"
        else ui_log "gpg_drive: $keyword -> $answer"; fi
        printf '%s\n' "$answer" >&"$write_fd"
        ;;
      "[GNUPG:] SC_OP_FAILURE"* | "[GNUPG:] BAD_PASSPHRASE"*)
        failed=1
        ui_log "gpg_drive: $line"
        ;;
      *)
        ui_log "$line"
        ;;
    esac
  done
  exec {read_fd}<&- {write_fd}>&-
  wait "$gpg_pid" 2>/dev/null || failed=1
  return "$failed"
}

# =============================================================================
# Entropy: diagnostics
# =============================================================================
entropy_record() {  # entropy_record OK|WARN|FAIL|INFO LABEL DETAIL
  local status=$1 label=$2 detail=$3 color padded_label
  case $status in
    OK)   color=$COLOR_GREEN;  ENTROPY_OK_COUNT=$((ENTROPY_OK_COUNT + 1)) ;;
    WARN) color=$COLOR_YELLOW; ENTROPY_WARN_COUNT=$((ENTROPY_WARN_COUNT + 1)) ;;
    FAIL) color=$COLOR_RED;    ENTROPY_FAIL_COUNT=$((ENTROPY_FAIL_COUNT + 1)) ;;
    *)    color=$COLOR_BLUE ;;
  esac
  padded_label=$(ui_pad "$label" 34)
  printf '  %s%-4s%s  %s %s\n' "$color" "$status" "$COLOR_RESET" "$padded_label" "$detail" >&2
  ENTROPY_REPORT+=$(printf '%-4s  %s %s' "$status" "$padded_label" "$detail")$'\n'
  ui_log "ENTROPY $status $label $detail"
}

entropy_diagnose() {
  local kernel_version entropy_available uptime_seconds virtualization hwrng_name
  local rngtest_output fips_failures verdict_color

  ENTROPY_OK_COUNT=0 ENTROPY_WARN_COUNT=0 ENTROPY_FAIL_COUNT=0 ENTROPY_REPORT=""
  ui_title "Entropy diagnostics"

  if timeout 3 head -c 64 /dev/random >/dev/null 2>&1; then
    entropy_record OK "Kernel CRNG" "initialized (/dev/random and getrandom() do not block)"
  else
    entropy_record FAIL "Kernel CRNG" "NOT initialized: /dev/random blocks"
  fi

  kernel_version=$(uname -r)
  if util_version_ge "${kernel_version%%-*}" 5.18; then
    entropy_record OK "Kernel $kernel_version" "BLAKE2s + ChaCha20 CSPRNG (>= 5.18)"
  else
    entropy_record WARN "Kernel $kernel_version" "legacy random generator (< 5.18)"
  fi

  entropy_available=$(cat /proc/sys/kernel/random/entropy_avail)
  if ((entropy_available >= 256)); then entropy_record OK "entropy_avail" "$entropy_available bits"
  else entropy_record WARN "entropy_avail" "$entropy_available bits (< 256)"; fi

  if grep -qw rdseed /proc/cpuinfo; then entropy_record OK "CPU source" "RDSEED + RDRAND"
  elif grep -qw rdrand /proc/cpuinfo; then entropy_record OK "CPU source" "RDRAND"
  else entropy_record WARN "CPU source" "neither RDRAND nor RDSEED"; fi

  hwrng_name="none"
  if [[ -r /sys/class/misc/hw_random/rng_current ]]; then
    hwrng_name=$(cat /sys/class/misc/hw_random/rng_current)
  fi
  if [[ $hwrng_name != none ]]; then entropy_record OK "Hardware RNG (hwrng)" "$hwrng_name"
  else entropy_record INFO "Hardware RNG (hwrng)" "none (not blocking)"; fi

  if grep -q jitterentropy /proc/crypto 2>/dev/null; then
    entropy_record OK "Jitter entropy (kernel)" "available"
  fi

  virtualization=$(systemd-detect-virt 2>/dev/null || true)
  if [[ -z $virtualization || $virtualization == none ]]; then
    entropy_record OK "Platform" "bare metal"
  elif [[ $hwrng_name == *virtio* ]]; then
    entropy_record WARN "Platform" "VM ($virtualization) with virtio-rng: the host sees everything"
  else
    entropy_record WARN "Platform" "VM ($virtualization) without virtio-rng"
  fi

  uptime_seconds=$(awk '{print int($1)}' /proc/uptime)
  if ((uptime_seconds >= 120)); then entropy_record OK "Uptime" "${uptime_seconds}s"
  else entropy_record WARN "Uptime" "${uptime_seconds}s: very recent boot, wait a little"; fi

  if pgrep -x rngd >/dev/null 2>&1; then entropy_record INFO "rngd" "running"; fi
  if pgrep -x haveged >/dev/null 2>&1; then entropy_record INFO "haveged" "running (useless on a recent kernel)"; fi

  if ((OPT_RNGTEST)); then
    if command -v rngtest >/dev/null; then
      rngtest_output=$(head -c 2500032 /dev/random | rngtest -c 1000 2>&1 || true)
      fips_failures=$(sed -n 's/.*FIPS 140-2 failures: \([0-9]*\).*/\1/p' <<<"$rngtest_output")
      if [[ -z $fips_failures ]]; then entropy_record WARN "FIPS 140-2 test (rngtest)" "unreadable result"
      elif ((fips_failures <= 3)); then entropy_record OK "FIPS 140-2 test (rngtest)" "$fips_failures failure(s) / 1000 blocks"
      elif ((fips_failures <= 10)); then entropy_record WARN "FIPS 140-2 test (rngtest)" "$fips_failures failures / 1000 blocks"
      else entropy_record FAIL "FIPS 140-2 test (rngtest)" "$fips_failures failures / 1000 blocks"; fi
    else
      entropy_record INFO "FIPS 140-2 test (rngtest)" "rngtest missing (package rng-tools5)"
    fi
  fi

  if ((ENTROPY_FAIL_COUNT)); then ENTROPY_VERDICT="FAIL"
  elif ((ENTROPY_WARN_COUNT)); then ENTROPY_VERDICT="WARNING"
  else ENTROPY_VERDICT="OK"; fi
  case $ENTROPY_VERDICT in
    OK)      verdict_color=$COLOR_GREEN ;;
    WARNING) verdict_color=$COLOR_YELLOW ;;
    *)       verdict_color=$COLOR_RED ;;
  esac
  printf '\n  Entropy status: %s%s%s  (%d OK, %d warning(s), %d blocking)\n' "$verdict_color" \
    "$ENTROPY_VERDICT" "$COLOR_RESET" "$ENTROPY_OK_COUNT" "$ENTROPY_WARN_COUNT" "$ENTROPY_FAIL_COUNT" >&2
  ENTROPY_REPORT+="Status: $ENTROPY_VERDICT ($ENTROPY_OK_COUNT OK, $ENTROPY_WARN_COUNT warning(s), $ENTROPY_FAIL_COUNT blocking)"$'\n'
  if [[ $ENTROPY_VERDICT == FAIL ]]; then ui_warn "Do NOT generate a key in this state."; fi
  return 0
}

# =============================================================================
# Entropy: collection from keyboard and mouse
#   Events (characters or movements + microsecond timestamps) are written to
#   /dev/random: the kernel mixes them into its pool (without crediting them).
#   Conservative estimate: 2 bits per keystroke, 1 bit per mouse movement.
# =============================================================================
entropy_mix_into_kernel() {  # stdin -> /dev/random
  [[ -w /dev/random ]] || { ui_warn "/dev/random is not writable"; return 1; }
  cat >/dev/random
}

# Discards keystrokes typed after the collection ended, so that they cannot
# answer the next question by accident (e.g. a stray "y"). Waits until the
# keyboard has been quiet for 1 second, for at most 5 seconds.
entropy_drain_keyboard() {
  local drain_deadline=$((SECONDS + 5)) terminal_settings
  # Echo off meanwhile, so that the discarded keys are not printed either.
  terminal_settings=$(stty -g </dev/tty 2>/dev/null || true)
  stty -echo </dev/tty 2>/dev/null || true
  sleep 1
  while ((SECONDS < drain_deadline)) && IFS= read -r -s -t 1 -n 1 _ </dev/tty; do
    :
  done
  if [[ -n $terminal_settings ]]; then stty "$terminal_settings" </dev/tty 2>/dev/null || true; fi
  return 0
}

entropy_collect_keyboard() {
  local needed_keystrokes=$(((OPT_ENTROPY_BITS + 1) / 2)) keystroke_count=0
  local character previous_character="" timestamp previous_timestamp collected_data=""
  [[ -r /dev/tty ]] || { ui_warn "No terminal: keyboard collection impossible"; return 1; }
  ui_info "Type RANDOM keys at an irregular pace ($needed_keystrokes keystrokes; holding a key down does not count)."
  previous_timestamp=$(util_now_microseconds)
  while ((keystroke_count < needed_keystrokes)); do
    IFS= read -r -s -n1 character </dev/tty || break
    timestamp=$(util_now_microseconds)
    # Ignore auto-repeat: same key less than 80 ms after the previous one.
    if [[ $character == "$previous_character" ]] && ((timestamp - previous_timestamp < 80000)); then
      previous_timestamp=$timestamp
      continue
    fi
    collected_data+="${character}${timestamp}|"
    previous_character=$character
    previous_timestamp=$timestamp
    keystroke_count=$((keystroke_count + 1))
    ui_progress "$keystroke_count" "$needed_keystrokes"
  done
  printf '\n  Done: stop typing.\n' >/dev/tty
  entropy_drain_keyboard
  ((keystroke_count >= needed_keystrokes)) || { ui_warn "Keyboard collection interrupted ($keystroke_count of $needed_keystrokes keystrokes)"; return 1; }
  printf '%s' "$collected_data" | entropy_mix_into_kernel || return 1
  collected_data=""
  ui_ok "Keyboard: $keystroke_count keystrokes mixed into the kernel pool (~$((keystroke_count * 2)) bits estimated)"
  ENTROPY_REPORT+="ADD   keyboard: $keystroke_count keystrokes (~$((keystroke_count * 2)) bits estimated), $(util_utc_now)"$'\n'
}

entropy_collect_mouse() {
  local needed_movements=$OPT_ENTROPY_BITS movement_count=0 event_line timestamp
  local collected_data="" read_fd mouse_pid
  local -a reader_command=(cat "$MOUSE_DEVICE")
  [[ -e $MOUSE_DEVICE ]] || { ui_warn "No mouse detected ($MOUSE_DEVICE missing): plug in a USB mouse"; return 1; }
  if [[ ! -r $MOUSE_DEVICE ]]; then
    ui_info "Reading $MOUSE_DEVICE requires administrator rights (sudo)"
    sudo -v || { ui_warn "sudo refused: mouse collection impossible"; return 1; }
    reader_command=(sudo -n cat "$MOUSE_DEVICE")
  fi
  util_require_commands od stdbuf timeout
  ui_info "Move the mouse irregularly ($needed_movements movements; 30 s without movement stops the collection)."
  coproc MOUSE_COPROC { trap - ERR; timeout 300 "${reader_command[@]}" 2>/dev/null | stdbuf -oL od -An -v -tu1 -w3; }
  mouse_pid=$MOUSE_COPROC_PID
  exec {read_fd}<&"${MOUSE_COPROC[0]}"
  while ((movement_count < needed_movements)) && IFS= read -r -t 30 event_line <&"$read_fd"; do
    timestamp=$(util_now_microseconds)
    collected_data+="${event_line}@${timestamp}|"
    # PS/2 event: buttons, dx, dy. Only actual movements are counted.
    if [[ $event_line =~ ^[[:space:]]*[0-9]+[[:space:]]+([0-9]+)[[:space:]]+([0-9]+) ]] \
       && [[ ${BASH_REMATCH[1]} != 0 || ${BASH_REMATCH[2]} != 0 ]]; then
      movement_count=$((movement_count + 1))
      ui_progress "$movement_count" "$needed_movements"
    fi
  done
  printf '\n' >/dev/tty
  exec {read_fd}<&-
  pkill -TERM -P "$mouse_pid" 2>/dev/null || true
  wait "$mouse_pid" 2>/dev/null || true
  ((movement_count > 0)) || { ui_warn "No mouse movement received"; return 1; }
  printf '%s' "$collected_data" | entropy_mix_into_kernel || return 1
  collected_data=""
  if ((movement_count < needed_movements)); then
    ui_warn "Mouse collection interrupted ($movement_count of $needed_movements movements)"
    return 1
  fi
  ui_ok "Mouse: $movement_count movements mixed into the kernel pool (~$movement_count bits estimated)"
  ENTROPY_REPORT+="ADD   mouse: $movement_count movements (~$movement_count bits estimated), $(util_utc_now)"$'\n'
}

# Hardware RNG of a connected YubiKey (OpenPGP GET CHALLENGE through
# scdaemon, in a throwaway GnuPG home): an entropy source independent from
# the computer. Only the OpenPGP application is used.
entropy_collect_yubikey() {
  local requested_bytes=512 rng_home random_dump hex_data byte_count escape_count   # 4096 bits
  if ! command -v ykman >/dev/null || [[ -z "$(ykman list --serials 2>/dev/null)" ]]; then
    ui_info "YubiKey hardware RNG: no YubiKey connected, skipped"
    return 1
  fi
  rng_home=$(mktemp -d -p /dev/shm yubiforge-rng.XXXXXX)
  CLEANUP_DIRS+=("$rng_home")
  gpgconf_scdaemon_content >"$rng_home/scdaemon.conf"
  random_dump=$(GNUPGHOME=$rng_home gpg-connect-agent --hex "SCD RANDOM $requested_bytes" /bye 2>>"$LOG_FILE" || true)
  GNUPGHOME=$rng_home gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf -- "$rng_home"
  # Hex dump lines: "D[offset]  XX XX ... XX  ascii"; keep only the hex bytes.
  hex_data=$(awk '/^D\[[0-9A-Fa-f]+\]  / {
      line = substr($0, index($0, "]") + 3)
      if (match(line, /^([0-9A-F][0-9A-F]  ?)+/)) { hex = substr(line, 1, RLENGTH); gsub(/ /, "", hex); printf "%s", hex }
    }' <<<"$random_dump")
  # The Assuan protocol escapes "%", CR and LF as "%XX": each escape adds 2 bytes.
  escape_count=$(grep -o '..' <<<"$hex_data" | grep -c '^25$' || true)
  byte_count=$((${#hex_data} / 2 - 2 * escape_count))
  if ((byte_count < requested_bytes / 2)); then
    ui_warn "YubiKey hardware RNG: no usable data (see $LOG_FILE), skipped"
    return 1
  fi
  printf '%s' "$hex_data" | entropy_mix_into_kernel || return 1
  hex_data="" random_dump=""
  ui_ok "YubiKey hardware RNG: $byte_count bytes ($((byte_count * 8)) bits) mixed into the kernel pool"
  ENTROPY_REPORT+="ADD   yubikey: $byte_count bytes from the YubiKey hardware RNG, $(util_utc_now)"$'\n'
}

# Entropy collection, run before every key generation. Keyboard AND mouse are
# mandatory: the YubiKey RNG is mixed in when available but is never the only
# extra source (a flaw found later in one generator must not weaken the key).
entropy_collect_all() {
  ui_title "Entropy collection"
  ui_info "The kernel generator is already strong; independent sources are mixed in as defense"
  ui_info "in depth: the YubiKey hardware RNG (when connected), random typing and mouse movements."
  entropy_collect_yubikey || true
  entropy_collect_keyboard \
    || ui_die "Keyboard entropy is mandatory: run again from a terminal and type until 100%."
  entropy_collect_mouse \
    || ui_die "Mouse entropy is mandatory: plug in a mouse (sudo may be needed to read it) and run again."
  return 0
}

# =============================================================================
# YubiKey: detection, compatibility, inspection
#   Firmware cannot be upgraded. OpenPGP on YubiKey 4/5: RSA up to 4096 on
#   every firmware; KDF and "cached" touch policies from 5.2.3 on.
# =============================================================================
yk_supports() {  # yk_supports FIRMWARE rsa4096|kdf|cached
  local firmware=$1 feature=$2
  case $feature in
    rsa4096)    util_version_ge "$firmware" 4.0.0 ;;
    kdf|cached) util_version_ge "$firmware" "$YK_MIN_KDF_FIRMWARE" ;;
    *)          return 1 ;;
  esac
}

yk_yes_no() { if yk_supports "$1" "$2"; then printf 'yes'; else printf 'NO'; fi; }

# One line per connected YubiKey: "serial|firmware|model|form factor"
yk_scan() {
  local serial device_info
  command -v ykman >/dev/null || return 0
  while IFS= read -r serial; do
    [[ -n $serial ]] || continue
    device_info=$(ykman --device "$serial" info 2>/dev/null) || continue
    printf '%s|%s|%s|%s\n' "$serial" \
      "$(sed -n 's/^Firmware version:[[:space:]]*//p' <<<"$device_info")" \
      "$(sed -n 's/^Device type:[[:space:]]*//p' <<<"$device_info")" \
      "$(sed -n 's/^Form factor:[[:space:]]*//p' <<<"$device_info")"
  done < <(ykman list --serials 2>/dev/null)
}

yk_oldest_firmware() {  # stdin: yk_scan output
  cut -d'|' -f2 | grep . | sort -V | head -n1
}

yk_print_advisories() {  # yk_print_advisories FIRMWARE
  local firmware=$1
  if util_version_ge "$firmware" 4.2.6 && ! util_version_ge "$firmware" 4.3.5; then
    ui_warn "Firmware $firmware: ROCA vulnerability (YSA-2017-01) in on-device RSA key generation."
    ui_warn "  YubiForge imports keys generated by GnuPG: not exploitable here, but replace this YubiKey."
  fi
  if util_version_ge "$firmware" 5.0.0 && ! util_version_ge "$firmware" 5.7.0; then
    ui_info "Firmware $firmware: affected by EUCLEAK (YSA-2024-03), an ECDSA side channel requiring physical access."
    ui_info "  RSA keys do not use ECDSA: YubiForge keys are not affected."
  fi
  return 0
}

# Reads the OpenPGP content of the single connected YubiKey WITHOUT changing
# anything (empty throwaway GnuPG home: no "stub" is created). Sets CARD_SLOT_FPRS.
yk_inspect_card() {  # yk_inspect_card SERIAL ; returns 1 if unreadable
  local serial=$1 inspect_home card_status openpgp_info slot_index algorithm_id key_parameter
  local holder_surname holder_given_name holder_name login public_key_url signature_count created_text fingerprint
  local -a slot_fprs=() slot_times=() slot_algorithms=()
  local -a slot_names=(Signature Encryption Authentication)

  CARD_SLOT_FPRS=""
  inspect_home=$(mktemp -d -p /dev/shm yubiforge-inspect.XXXXXX)
  CLEANUP_DIRS+=("$inspect_home")
  gpgconf_scdaemon_content >"$inspect_home/scdaemon.conf"
  gpgconf --kill scdaemon >/dev/null 2>&1 || true
  card_status=$(GNUPGHOME=$inspect_home gpg --batch --card-status --with-colons 2>>"$LOG_FILE" || true)
  GNUPGHOME=$inspect_home gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf -- "$inspect_home"
  if ! grep -q '^fpr:' <<<"$card_status"; then
    ui_warn "OpenPGP content of YubiKey $serial is unreadable (is pcscd running? see $LOG_FILE)"
    return 1
  fi

  IFS=: read -r _ 'slot_fprs[0]' 'slot_fprs[1]' 'slot_fprs[2]' _ < <(grep -m1 '^fpr:' <<<"$card_status")
  IFS=: read -r _ 'slot_times[0]' 'slot_times[1]' 'slot_times[2]' _ \
    < <(grep -m1 '^fprtime:' <<<"$card_status" || echo "fprtime::::")
  while IFS=: read -r _ slot_index algorithm_id key_parameter _; do
    [[ $slot_index =~ ^[123]$ ]] || continue
    case $algorithm_id in
      1)  slot_algorithms[slot_index - 1]="RSA $key_parameter" ;;
      *)  slot_algorithms[slot_index - 1]="elliptic curve (algorithm $algorithm_id $key_parameter)" ;;
    esac
  done < <(grep '^keyattr:' <<<"$card_status")
  # Colon format: "name:GIVEN_NAME:SURNAME:"
  IFS=: read -r _ holder_given_name holder_surname _ < <(grep -m1 '^name:' <<<"$card_status" || echo "name:::")
  holder_name="$holder_given_name $holder_surname"
  holder_name=${holder_name# }
  holder_name=${holder_name% }
  login=$(grep -m1 '^login:' <<<"$card_status" | cut -d: -f2 | sed 's/%3a/:/gI' || true)
  public_key_url=$(grep -m1 '^url:' <<<"$card_status" | cut -d: -f2 | sed 's/%3a/:/gI' || true)
  signature_count=$(grep -m1 '^sigcount:' <<<"$card_status" | cut -d: -f2 || true)
  openpgp_info=$(ykman --device "$serial" openpgp info 2>>"$LOG_FILE" || true)

  printf '  OpenPGP content of YubiKey %s:\n' "$serial" >&2
  for slot_index in 0 1 2; do
    fingerprint=${slot_fprs[slot_index]:-}
    fingerprint=${fingerprint^^}
    if [[ -z $fingerprint || $fingerprint =~ ^0+$ ]]; then
      printf '    %s : (empty)\n' "$(ui_pad "${slot_names[slot_index]}" 16)" >&2
      CARD_SLOT_FPRS+="- "
    else
      created_text=""
      if [[ ${slot_times[slot_index]:-0} =~ ^[1-9][0-9]*$ ]]; then
        created_text=", created $(date -d "@${slot_times[slot_index]}" +%F)"
      fi
      printf '    %s : %s  [%s%s]\n' "$(ui_pad "${slot_names[slot_index]}" 16)" "$fingerprint" \
        "${slot_algorithms[slot_index]:-?}" "$created_text" >&2
      CARD_SLOT_FPRS+="$fingerprint "
    fi
  done
  CARD_SLOT_FPRS=${CARD_SLOT_FPRS% }
  if [[ -n $holder_name ]];     then printf '    Cardholder       : %s\n' "$holder_name" >&2; fi
  if [[ -n $login ]];           then printf '    Login            : %s\n' "$login" >&2; fi
  if [[ -n $public_key_url ]];  then printf '    Public key URL   : %s\n' "$public_key_url" >&2; fi
  if [[ -n $signature_count ]]; then printf '    Signatures made  : %s\n' "$signature_count" >&2; fi
  if [[ -n $openpgp_info ]]; then
    grep -E '^(PIN tries remaining|Admin PIN tries remaining|KDF enabled)' <<<"$openpgp_info" | sed 's/^/    /' >&2 || true
    if grep -qE '^Admin PIN tries remaining:[[:space:]]*0' <<<"$openpgp_info"; then
      ui_warn "The admin PIN is blocked on this YubiKey: only a reset is possible."
    fi
  fi
  return 0
}

yk_card_is_empty() { [[ $CARD_SLOT_FPRS == "- - -" ]]; }

yk_wait_for_single() {  # yk_wait_for_single INDEX [TOTAL] -> prints the serial number
  local yubikey_index=$1 yubikey_label=$1 serials yubikey_count
  if [[ -n ${2:-} ]]; then yubikey_label="$1 of $2"; fi
  while :; do
    ui_prompt "Plug in YubiKey #$yubikey_label (only one YubiKey connected), then press Enter… " >/dev/null \
      || ui_die "No terminal available"
    serials=$(ykman list --serials 2>/dev/null || true)
    yubikey_count=$(grep -c . <<<"$serials" || true)
    if ((yubikey_count == 1)); then printf '%s' "$serials"; return 0; fi
    if ((yubikey_count == 0)) && yk_pcsc_refused; then yk_explain_pcsc_refusal; ui_die "No access to smart cards"; fi
    ui_warn "$yubikey_count YubiKey(s) detected: exactly one is required."
  done
}

# =============================================================================
# Protection profiles
#   maximum  : touch "fixed", signature PIN "always", workstation PIN every use
#   high     : touch "on",    signature PIN "always", workstation PIN every use
#   standard : touch "cached", signature PIN "once",  workstation PIN per session
# Individual options (--touch, --signature-pin, --daily-pin) override a profile.
# =============================================================================
protection_settings() {  # protection_settings PROFILE -> "touch signature_pin daily_pin"
  case $1 in
    maximum)  printf 'fixed always operation\n' ;;
    high)     printf 'on always operation\n' ;;
    standard) printf 'cached once session\n' ;;
    *)        return 1 ;;
  esac
}

protection_describe() {  # protection_describe generate|yubikey -> one line for the current settings
  local touch_text pin_text daily_text
  case $OPT_TOUCH_POLICY in
    fixed)        touch_text="touch every use (locked)" ;;
    on)           touch_text="touch every use" ;;
    cached)       touch_text="touch valid 15 s" ;;
    cached-fixed) touch_text="touch valid 15 s (locked)" ;;
    off)          touch_text="no touch" ;;
    *)            touch_text="touch $OPT_TOUCH_POLICY" ;;
  esac
  if [[ $OPT_SIGNATURE_PIN == always ]]; then pin_text="card PIN every signature"; else pin_text="card PIN once per session"; fi
  if [[ $OPT_DAILY_PIN == operation ]]; then daily_text="workstation PIN every use"; else daily_text="workstation PIN once per session"; fi
  # The workstation setting is written by "generate" (daily-config), not by "yubikey".
  if [[ $1 == yubikey ]]; then printf '%s: %s, %s' "$KEY_PROTECTION" "$touch_text" "$pin_text"
  else printf '%s: %s, %s, %s' "$KEY_PROTECTION" "$touch_text" "$pin_text" "$daily_text"; fi
}

protection_menu() {  # sets KEY_PROTECTION
  local reply
  {
    printf '\n  Protection level (YubiKey PIN and touch):\n\n'
    printf '   1) maximum   PIN + touch for EVERY signature, decryption and SSH use;\n'
    printf '                the touch requirement is locked on the YubiKey (only an\n'
    printf '                OpenPGP reset, i.e. reprogramming from the backup, removes it)\n'
    printf '   2) high      PIN + touch for every use; the touch requirement can be\n'
    printf '                relaxed later with the admin PIN\n'
    printf '   3) standard  PIN once per session, one touch stays valid 15 s;\n'
    printf '                more comfortable for frequent SSH / git use\n\n'
  } >&2
  while :; do
    reply=$(ui_prompt "  Your choice [1]: ") || ui_die "No terminal to choose the protection level (use --protection)"
    case ${reply:-1} in
      1|maximum)  KEY_PROTECTION=maximum; break ;;
      2|high)     KEY_PROTECTION=high; break ;;
      3|standard) KEY_PROTECTION=standard; break ;;
      *)          ui_warn "Answer 1, 2 or 3." ;;
    esac
  done
}

# Resolves the profile (--protection, stored profile, menu, or maximum in -y
# mode), then fills the settings that no individual option has set.
protection_resolve() {  # protection_resolve generate|yubikey
  local context=$1 touch_default signature_default daily_default
  if [[ -n $OPT_PROTECTION ]]; then
    KEY_PROTECTION=$OPT_PROTECTION
  elif [[ -z $KEY_PROTECTION ]]; then
    if ((OPT_YES)) || [[ -n $OPT_TOUCH_POLICY && -n $OPT_SIGNATURE_PIN && -n $OPT_DAILY_PIN ]]; then
      KEY_PROTECTION=maximum
    else
      protection_menu
    fi
  fi
  read -r touch_default signature_default daily_default < <(protection_settings "$KEY_PROTECTION") \
    || ui_die "Unknown protection profile: $KEY_PROTECTION"
  OPT_TOUCH_POLICY=${OPT_TOUCH_POLICY:-$touch_default}
  OPT_SIGNATURE_PIN=${OPT_SIGNATURE_PIN:-$signature_default}
  OPT_DAILY_PIN=${OPT_DAILY_PIN:-$daily_default}
  ui_ok "Protection $(protection_describe "$context")"
}

# =============================================================================
# YubiKey planning (generate): how many YubiKeys; one plugged in now adds its
# hardware RNG to the entropy and has its firmware checked (KDF, cached touch)
# =============================================================================
yubikey_plan() {
  local reply
  ui_info "Plan at least 2 YubiKeys: one for daily use, one kept in a safe place. They all"
  ui_info "receive the SAME subkeys; with a single YubiKey, losing it means restoring the offline backup."
  if [[ -n $OPT_YUBIKEYS ]]; then
    KEY_YUBIKEY_COUNT=$OPT_YUBIKEYS
  elif ((OPT_YES)); then
    KEY_YUBIKEY_COUNT=2
  else
    while :; do
      reply=$(ui_prompt "How many YubiKeys will hold this key? [2]: ") || ui_die "No terminal (use --yubikeys)"
      reply=${reply:-2}
      [[ $reply =~ ^[1-9][0-9]?$ ]] && break
      ui_warn "Answer a number between 1 and 99."
    done
    KEY_YUBIKEY_COUNT=$reply
  fi
  if ((KEY_YUBIKEY_COUNT == 1)); then ui_warn "A single YubiKey is a single point of failure: a second one is strongly advised."
  else ui_ok "$KEY_YUBIKEY_COUNT YubiKeys planned"; fi
  ui_info "A YubiKey plugged in now adds its hardware RNG to the entropy; its firmware is checked"
  ui_info "(KDF and one-touch-for-15-s need >= $YK_MIN_KDF_FIRMWARE). RSA 4096 works on every YubiKey 4/5."
  if ((!OPT_YES)); then
    ui_prompt "Plug in a YubiKey now (or all of them), then press Enter… " >/dev/null || true
  fi
  return 0
}

# =============================================================================
# Key validity (generate): one number of years for the primary key and subkeys
# =============================================================================
validity_ask_years() {  # validity_ask_years PROMPT DEFAULT MIN MAX -> prints "<N>y"
  local prompt_text=$1 default_years=$2 minimum_years=$3 maximum_years=$4 reply
  while :; do
    reply=$(ui_prompt "$prompt_text ($minimum_years to $maximum_years) [$default_years]: ") \
      || ui_die "No terminal (use --expire / --primary-expire)"
    reply=${reply:-$default_years}
    if [[ $reply =~ ^[0-9]{1,2}$ ]] && ((10#$reply >= minimum_years && 10#$reply <= maximum_years)); then
      printf '%sy' "$((10#$reply))"
      return 0
    fi
    ui_warn "Answer a number of years between $minimum_years and $maximum_years."
  done
}

validity_ask() {
  local primary_days subkey_days
  if ((!OPT_YES)) && ((!OPT_PRIMARY_EXPIRE_GIVEN || !OPT_SUBKEY_EXPIRE_GIVEN)); then
    ui_info "Both expire unless extended with 'renew' (offline, from the backup; the YubiKeys"
    ui_info "need no change). The primary key stays offline and can live longer (it can also"
    ui_info "be revoked at any time); the subkeys travel on the YubiKeys: a shorter period"
    ui_info "limits the damage of a lost YubiKey."
    if ((!OPT_PRIMARY_EXPIRE_GIVEN)); then KEY_PRIMARY_EXPIRE=$(validity_ask_years "Primary key validity in years" 5 2 20); fi
    if ((!OPT_SUBKEY_EXPIRE_GIVEN)); then KEY_SUBKEY_EXPIRE=$(validity_ask_years "Subkey validity in years" 2 1 10); fi
  fi
  ui_ok "Validity: primary key $KEY_PRIMARY_EXPIRE, subkeys $KEY_SUBKEY_EXPIRE"
  primary_days=$(util_duration_days "$KEY_PRIMARY_EXPIRE")
  subkey_days=$(util_duration_days "$KEY_SUBKEY_EXPIRE")
  if ((primary_days >= 0 && (subkey_days < 0 || subkey_days > primary_days))); then
    ui_warn "The subkeys outlive the primary key: they stop working when the primary key expires."
  fi
  return 0
}

# =============================================================================
# Summary of the choices (generate): GOOD (green) = most secure choice,
# FAIR (orange) = acceptable but weaker, WEAK (red) = noticeably weaker.
# =============================================================================
util_duration_days() {  # util_duration_days DURATION -> days (-1 for never)
  local duration=$1 amount unit
  if [[ ! $duration =~ ^([0-9]+)([dwmy]?)$ ]]; then printf '%s' -1; return 0; fi
  amount=${BASH_REMATCH[1]} unit=${BASH_REMATCH[2]}
  case $unit in
    y) printf '%s' $((amount * 365)) ;;
    m) printf '%s' $((amount * 30)) ;;
    w) printf '%s' $((amount * 7)) ;;
    *) printf '%s' "$amount" ;;
  esac
}

summary_record() {  # summary_record GOOD|FAIR|WEAK|INFO LABEL VALUE [NOTE]
  local rating=$1 label=$2 value=$3 note=${4:-} color padded_label
  case $rating in
    GOOD) color=$COLOR_GREEN ;;
    FAIR) color=$COLOR_ORANGE; SUMMARY_FAIR_COUNT=$((SUMMARY_FAIR_COUNT + 1)) ;;
    WEAK) color=$COLOR_RED;    SUMMARY_WEAK_COUNT=$((SUMMARY_WEAK_COUNT + 1)) ;;
    *)    color=$COLOR_BLUE ;;
  esac
  padded_label=$(ui_pad "$label" 22)
  printf '  %s%-4s%s  %s %s\n' "$color" "$rating" "$COLOR_RESET" "$padded_label" "$value" >&2
  if [[ -n $note ]]; then printf '        %s %s%s%s\n' "$(ui_pad "" 22)" "$color" "$note" "$COLOR_RESET" >&2; fi
  SUMMARY_REPORT+=$(printf '%-4s  %s %s%s' "$rating" "$padded_label" "$value" "${note:+ ($note)}")$'\n'
}

summary_rate_validity() {  # summary_rate_validity LABEL DURATION GOOD_MAX_YEARS
  local label=$1 duration=$2 good_max_years=$3 days
  days=$(util_duration_days "$duration")
  if ((days < 0)); then summary_record WEAK "$label" "never" "no safety net if every backup and revocation certificate is lost"
  elif ((days <= good_max_years * 366)); then summary_record GOOD "$label" "$duration"
  else summary_record FAIR "$label" "$duration" "long period: weaker safety net (the revocation certificates remain the answer)"; fi
}

# Shows every choice with its rating and asks for confirmation (automatic with -y).
summary_confirm() {
  local alias_address added_sources
  SUMMARY_REPORT="" SUMMARY_FAIR_COUNT=0 SUMMARY_WEAK_COUNT=0
  ui_title "Summary of your choices"
  printf '  %sGOOD%s most secure choice   %sFAIR%s acceptable, weaker   %sWEAK%s weakens security noticeably\n\n' \
    "$COLOR_GREEN" "$COLOR_RESET" "$COLOR_ORANGE" "$COLOR_RESET" "$COLOR_RED" "$COLOR_RESET" >&2

  summary_record INFO "Identity" "$KEY_NAME <$KEY_EMAIL>"
  for alias_address in "${KEY_ALIASES[@]}"; do summary_record INFO "Alias" "$KEY_NAME <$alias_address>"; done

  if util_is_online; then summary_record WEAK "Machine" "ONLINE (--allow-online)" "the key is created on a machine reachable from outside"
  else summary_record GOOD "Machine" "offline"; fi
  if util_ptrace_open; then summary_record FAIR "Process isolation" "ptrace_scope 0" "processes of your user can read each other's memory (sudo sysctl kernel.yama.ptrace_scope=1)"
  else summary_record GOOD "Process isolation" "ptrace restricted"; fi
  # The clock becomes the creation date of the key: a wrong one is permanent.
  if (($(date -u +%s) < $(date -u -d "$RELEASE_DATE" +%s))); then
    summary_record WEAK "Clock (UTC)" "$(date -u '+%F %H:%M')" "earlier than this YubiForge release: set it (sudo date -u -s 'YYYY-MM-DD HH:MM')"
  else
    summary_record INFO "Clock (UTC)" "$(date -u '+%F %H:%M')" "becomes the creation date of the key: check it"
  fi
  if util_swap_active; then summary_record WEAK "Swap" "enabled (--allow-swap)" "secrets could be written to disk (sudo swapoff -a)"
  else summary_record GOOD "Swap" "disabled"; fi
  if [[ $(util_fs_type "$OPT_WORKDIR") == tmpfs ]]; then summary_record GOOD "Working directory" "in RAM ($OPT_WORKDIR)"
  else summary_record WEAK "Working directory" "on disk ($OPT_WORKDIR)" "secrets touch the disk"; fi

  case $ENTROPY_VERDICT in
    OK) summary_record GOOD "Entropy status" "OK" ;;
    *)  summary_record FAIR "Entropy status" "$ENTROPY_VERDICT" "see the entropy diagnostics above" ;;
  esac
  added_sources=$(grep '^ADD' <<<"$ENTROPY_REPORT" | awk '{sub(":", "", $2); print $2}' | sort -u | tr '\n' ' ' || true)
  if [[ $added_sources == *yubikey* ]]; then summary_record GOOD "Extra entropy" "${added_sources% }"
  else summary_record GOOD "Extra entropy" "${added_sources% }" "no YubiKey RNG (none connected)"; fi

  if ((KEY_YUBIKEY_COUNT >= 2)); then summary_record GOOD "YubiKeys planned" "$KEY_YUBIKEY_COUNT"
  else summary_record FAIR "YubiKeys planned" "$KEY_YUBIKEY_COUNT" "single point of failure: plan a second one"; fi
  if [[ -n $KEY_OLDEST_FIRMWARE ]]; then summary_record GOOD "Oldest YubiKey" "firmware $KEY_OLDEST_FIRMWARE"
  else summary_record INFO "Oldest YubiKey" "unknown (RSA 4096 fits any YubiKey 4/5)"; fi
  summary_record GOOD "Algorithm" "RSA 4096 bits (NSA CNSA 1.0)"
  if [[ $KEY_PREFERENCES == broad ]]; then summary_record FAIR "Preferences" "broad (--no-cnsa)" "AES-128/192 and SHA-256 accepted as fallbacks"
  else summary_record GOOD "Preferences" "CNSA (AES-256, SHA-512/384 only)"; fi
  summary_rate_validity "Primary key validity" "$KEY_PRIMARY_EXPIRE" 5
  summary_rate_validity "Subkey validity" "$KEY_SUBKEY_EXPIRE" 3

  summary_record INFO "Protection profile" "$KEY_PROTECTION"
  case $OPT_TOUCH_POLICY in
    fixed)        summary_record GOOD "Touch" "every use, locked" ;;
    on)           summary_record FAIR "Touch" "every use" "can be disabled by anyone knowing the admin PIN" ;;
    cached)       summary_record FAIR "Touch" "valid 15 s" "the YubiKey can be used without you during 15 s" ;;
    cached-fixed) summary_record FAIR "Touch" "valid 15 s, locked" "the YubiKey can be used without you during 15 s" ;;
    off)          summary_record WEAK "Touch" "never" "malware can use the YubiKey whenever the PIN is cached" ;;
  esac
  if [[ $OPT_SIGNATURE_PIN == always ]]; then summary_record GOOD "Card signature PIN" "every signature"
  else summary_record FAIR "Card signature PIN" "once per session"; fi
  if [[ $OPT_DAILY_PIN == operation ]]; then summary_record GOOD "Workstation PIN" "every use"
  else summary_record FAIR "Workstation PIN" "once per session"; fi

  if [[ -n $OPT_PASSPHRASE_FILE ]]; then summary_record INFO "Passphrase" "read from $OPT_PASSPHRASE_FILE"
  else summary_record INFO "Passphrase" "next step (random 150-bit recommended)"; fi

  printf '\n  %s%d WEAK%s, %s%d FAIR%s (see '\''%s guide'\'' for the impact of each choice)\n' \
    "$COLOR_RED" "$SUMMARY_WEAK_COUNT" "$COLOR_RESET" "$COLOR_ORANGE" "$SUMMARY_FAIR_COUNT" "$COLOR_RESET" "$SCRIPT_NAME" >&2
  SUMMARY_REPORT+="Totals: $SUMMARY_WEAK_COUNT WEAK, $SUMMARY_FAIR_COUNT FAIR"$'\n'
  if ((SUMMARY_WEAK_COUNT)); then ui_warn "Some choices noticeably weaken the security of this key."; fi
  ui_confirm "Generate the key with these settings?" \
    || ui_die "Aborted: nothing was generated. Re-run with other options ('$SCRIPT_NAME guide' explains them)."
}

# =============================================================================
# Algorithm: RSA 4096 only (NSA CNSA 1.0, the interim suite until post-quantum
# YubiKeys exist; not affected by EUCLEAK, which targets ECDSA). The connected
# YubiKeys are scanned to record the oldest firmware (KDF, cached touch).
# =============================================================================
algo_resolve() {
  local scan_lines="" oldest_firmware=""
  if command -v ykman >/dev/null; then scan_lines=$(yk_scan); fi
  if [[ -n $scan_lines ]]; then
    oldest_firmware=$(yk_oldest_firmware <<<"$scan_lines")
    KEY_OLDEST_FIRMWARE=$oldest_firmware
    ui_info "Connected YubiKeys: $(cut -d'|' -f1,2 <<<"$scan_lines" | tr '|' '@' | tr '\n' ' ')(oldest firmware: $oldest_firmware)"
  else
    ui_info "No YubiKey connected: firmware unknown (RSA 4096 fits any YubiKey 4/5)."
  fi
  KEY_ALGO=rsa4096
  ui_ok "Algorithm: RSA 4096 bits (NSA CNSA 1.0; not affected by EUCLEAK, which targets ECDSA only)"
}

# =============================================================================
# Key audit (best practices)
# =============================================================================
audit_record() {  # audit_record OK|WARN|FAIL|INFO MESSAGE
  local status=$1 message=$2 color
  case $status in
    OK)   color=$COLOR_GREEN ;;
    WARN) color=$COLOR_YELLOW; AUDIT_WARN_COUNT=$((AUDIT_WARN_COUNT + 1)) ;;
    FAIL) color=$COLOR_RED;    AUDIT_FAIL_COUNT=$((AUDIT_FAIL_COUNT + 1)) ;;
    *)    color=$COLOR_BLUE ;;
  esac
  printf '  %s%-4s%s  %s\n' "$color" "$status" "$COLOR_RESET" "$message" >&2
  AUDIT_REPORT+=$(printf '%-4s  %s' "$status" "$message")$'\n'
}

# One line per signature packet: "class digest key_flags has_backsig"
audit_signature_summary() {  # audit_signature_summary < gpg --list-packets output
  awk '
    function flush_signature() {
      if (in_signature) print signature_class, digest_algorithm, (key_flags == "" ? "-" : key_flags), has_backsig
    }
    /^:signature packet:/ {
      flush_signature(); in_signature = 1
      signature_class = ""; digest_algorithm = ""; key_flags = ""; has_backsig = 0
      next
    }
    /^:/ { flush_signature(); in_signature = 0; next }
    in_signature && /sigclass/ {
      match($0, /sigclass 0x[0-9a-fA-F]+/); signature_class = substr($0, RSTART + 9, RLENGTH - 9)
    }
    in_signature && /^[ \t]+digest algo/ {
      split($0, after_label, /digest algo /); split(after_label[2], algorithm_part, ",")
      digest_algorithm = algorithm_part[1]
    }
    in_signature && /key flags:/ {
      match($0, /key flags: [0-9A-Fa-f]+/); key_flags = substr($0, RSTART + 11, RLENGTH - 11)
    }
    in_signature && /subpkt 32 / { has_backsig = 1 }
    END { flush_signature() }'
}

# Sorted, unique algorithm IDs of a preference subpacket across all self-signatures.
audit_preference_ids() {  # audit_preference_ids PACKET_DUMP PREFERENCE_NAME
  grep -o "$2: [0-9 ]*" <<<"$1" | cut -d: -f2 | tr ' ' '\n' | grep . | sort -un | tr '\n' ' ' || true
}

audit_key() {
  local public_key_file="$EXPORT_DIR/public-key.asc" colon_listing packet_dump signature_summary now_epoch
  local primary_length primary_algorithm primary_expiry primary_capabilities
  local capability subkey_count subkey_line subkey_validity subkey_length subkey_algorithm
  local subkey_expiry subkey_capabilities hash_preferences cipher_preferences
  local wrapped_file symkey_line envelope_dump revocation_count sq_output

  AUDIT_REPORT="" AUDIT_WARN_COUNT=0 AUDIT_FAIL_COUNT=0
  ui_title "Audit of key $KEY_FPR"
  [[ -s $public_key_file ]] || ui_die "Public key missing: $public_key_file"
  now_epoch=$(date +%s)
  colon_listing=$(gpg --with-colons --fixed-list-mode --list-keys "$KEY_FPR" 2>/dev/null)

  # Primary key: Certify only, strong algorithm.
  IFS=: read -r _ _ primary_length primary_algorithm _ _ primary_expiry _ _ _ _ primary_capabilities _ _ _ _ _ \
    < <(grep '^pub:' <<<"$colon_listing")
  if [[ ${primary_capabilities//[A-Z]/} == c ]]; then audit_record OK "Primary: Certify usage only"
  else audit_record FAIL "Primary: usages '${primary_capabilities//[A-Z]/}' (expected: c only)"; fi
  if [[ $primary_algorithm == 1 ]] && ((primary_length >= 4096)); then audit_record OK "Primary: RSA $primary_length"
  else audit_record FAIL "Primary: algorithm $primary_algorithm ($primary_length bits), expected RSA 4096"; fi
  if [[ -z $primary_expiry ]]; then audit_record WARN "Primary: no expiration (recommended: 2y, extended with 'renew')"
  else audit_record OK "Primary: expires on $(date -d "@$primary_expiry" +%F)"; fi

  # Subkeys: one per usage, strong algorithms, reasonable expiration.
  for capability in s e a; do
    subkey_count=$(awk -F: -v wanted="$capability" '$1 == "sub" && $2 !~ /[erd]/ && index($12, wanted)' <<<"$colon_listing" | wc -l)
    if ((subkey_count >= 1)); then audit_record OK "Subkey '$capability' present"
    else audit_record FAIL "No valid '$capability' subkey"; fi
  done
  while IFS= read -r subkey_line; do
    IFS=: read -r _ subkey_validity subkey_length subkey_algorithm _ _ subkey_expiry _ _ _ _ subkey_capabilities _ _ _ _ _ \
      <<<"$subkey_line"
    [[ $subkey_validity =~ [erd] ]] && continue
    if [[ $subkey_algorithm == 1 ]] && ((subkey_length >= 4096)); then audit_record OK "Subkey $subkey_capabilities: RSA $subkey_length"
    else audit_record FAIL "Subkey $subkey_capabilities: algorithm $subkey_algorithm ($subkey_length bits), expected RSA 4096"; fi
    if [[ -z $subkey_expiry ]]; then
      audit_record WARN "Subkey $subkey_capabilities: no expiration"
    elif ((subkey_expiry - now_epoch > 3 * 366 * 86400)); then
      audit_record WARN "Subkey $subkey_capabilities: far-off expiration ($(date -d "@$subkey_expiry" +%F))"
    else
      audit_record OK "Subkey $subkey_capabilities: expires on $(date -d "@$subkey_expiry" +%F)"
    fi
  done < <(grep '^sub:' <<<"$colon_listing")

  # User IDs: no comment.
  if awk -F: '$1 == "uid" && $10 ~ /\(/' <<<"$colon_listing" | grep -q .; then
    audit_record WARN "UID with a comment (not recommended)"
  else
    audit_record OK "$(grep -c '^uid:' <<<"$colon_listing") UID(s), no comment"
  fi

  # Self-signatures: SHA-512 digests and cross-certified signing subkeys.
  packet_dump=$(gpg --list-packets "$public_key_file" 2>/dev/null)
  signature_summary=$(audit_signature_summary <<<"$packet_dump")
  if awk '$2 != 10' <<<"$signature_summary" | grep -q .; then
    audit_record WARN "Self-signatures: digest other than SHA-512 ($(awk '{print $2}' <<<"$signature_summary" | sort -u | tr '\n' ' '))"
  else
    audit_record OK "All self-signatures use SHA-512 ($(wc -l <<<"$signature_summary"))"
  fi
  if awk '$1 == "18" && $3 ~ /^0?2$/ && $4 == 0' <<<"$signature_summary" | grep -q .; then
    audit_record FAIL "Signing subkey without cross-certification (back-signature)"
  else
    audit_record OK "Signing subkeys are cross-certified"
  fi

  # Published preferences.
  hash_preferences=$(audit_preference_ids "$packet_dump" pref-hash-algos)
  cipher_preferences=$(audit_preference_ids "$packet_dump" pref-sym-algos)
  if [[ " $hash_preferences" =~ \ (1|2|3)\  ]]; then audit_record FAIL "Digest preferences include MD5/SHA-1/RIPEMD ($hash_preferences)"
  elif [[ $hash_preferences =~ ^(9\ )?10\ $ ]]; then audit_record OK "Digest preferences: SHA-512/384 only (CNSA; ids $hash_preferences)"
  else audit_record OK "Digest preferences: SHA-512/384/256 (broad; ids $hash_preferences)"; fi
  if [[ " $cipher_preferences" =~ \ (1|2|3)\  ]]; then audit_record FAIL "Cipher preferences include IDEA/3DES/CAST5 ($cipher_preferences)"
  elif [[ $cipher_preferences == "9 " ]]; then audit_record OK "Cipher preferences: AES-256 only (CNSA; ids $cipher_preferences)"
  else audit_record OK "Cipher preferences: AES-256/192/128 (broad; ids $cipher_preferences)"; fi
  if [[ $primary_algorithm == 1 ]] && ((primary_length >= 3072)); then
    audit_record OK "Algorithm: RSA $primary_length, in NSA CNSA 1.0 (interim until post-quantum)"
  else
    audit_record FAIL "Algorithm: not RSA >= 3072, not in NSA CNSA 1.0"
  fi
  if grep -q 'features: 01)' <<<"$packet_dump"; then audit_record OK "Advertised features: MDC only (no LibrePGP AEAD)"
  else audit_record WARN "Advertised features: $(grep -m1 -o 'features: [0-9A-F]*' <<<"$packet_dump")"; fi

  # Wrapped secret exports.
  for wrapped_file in secret-keys.sym.asc secret-subkeys.sym.asc; do
    if [[ ! -s $EXPORT_DIR/$wrapped_file ]]; then audit_record FAIL "$wrapped_file missing"; continue; fi
    envelope_dump=$(gpg --batch --pinentry-mode cancel --list-packets "$EXPORT_DIR/$wrapped_file" 2>/dev/null || true)
    symkey_line=$(grep -m1 '^:symkey enc packet' <<<"$envelope_dump" || true)
    if [[ $symkey_line == *"cipher 9,"*"s2k 3, hash 10"* ]] && grep -q 'mdc_method: 2' <<<"$envelope_dump"; then
      audit_record OK "$wrapped_file: AES-256, iterated SHA-512 S2K, integrity protected (MDC)"
    else
      audit_record WARN "$wrapped_file: unexpected protection ($symkey_line)"
    fi
  done

  # Revocation certificates.
  revocation_count=$(find "$EXPORT_DIR" -maxdepth 1 -name 'revocation-*.asc' | wc -l)
  if ((revocation_count >= 1)); then audit_record OK "$revocation_count revocation certificate(s)"
  else audit_record FAIL "No revocation certificate"; fi

  # External linter (Sequoia), when available.
  if command -v sq >/dev/null; then
    if sq_output=$(sq --home=none cert lint --cert-file "$public_key_file" 2>&1); then
      audit_record OK "sq cert lint: no issue"
    else
      audit_record WARN "sq cert lint reports issues:"
      printf '%s\n' "$sq_output" | sed 's/^/        /' >&2
      AUDIT_REPORT+="$sq_output"$'\n'
    fi
  else
    audit_record INFO "sq (Sequoia) missing: external lint skipped"
  fi

  printf '%s' "$AUDIT_REPORT" >"$EXPORT_DIR/audit-report.txt"
  if ((AUDIT_FAIL_COUNT)); then
    ui_warn "Audit: $AUDIT_FAIL_COUNT blocking issue(s), $AUDIT_WARN_COUNT warning(s)"
    return 1
  fi
  if ((AUDIT_WARN_COUNT)); then ui_warn "Audit: $AUDIT_WARN_COUNT warning(s)"
  else ui_ok "Audit: compliant"; fi
  return 0
}

# =============================================================================
# Key generation and exports
# =============================================================================
export_refresh_checksums() {
  # shellcheck disable=SC2094  # SHA256SUMS is excluded from the list it is written to
  (cd "$EXPORT_DIR" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%f\0' | sort -z | xargs -0 sha256sum >SHA256SUMS)
}

# Four revocation certificates, one per reason. Like GnuPG, a leading ":" on
# the BEGIN line prevents accidental import (remove it to revoke).
keygen_create_revocations() {
  local reason_code reason_tag reason_text certificate_file answer_spec
  cp "$GNUPG_HOME_DIR/openpgp-revocs.d/$KEY_FPR.rev" "$EXPORT_DIR/revocation-0-no-reason.asc"
  # gpg menu codes: 1 = compromised (0x02), 2 = superseded (0x01), 3 = no longer used (0x03)
  for reason_code in 1 2 3; do
    case $reason_code in
      1) reason_tag="compromised";    reason_text="Key compromised" ;;
      2) reason_tag="superseded";     reason_text="Key superseded" ;;
      3) reason_tag="no-longer-used"; reason_text="Key no longer used" ;;
    esac
    certificate_file="$EXPORT_DIR/revocation-$reason_code-$reason_tag.asc"
    answer_spec=$(
      gpg_answer gen_revoke.okay y
      gpg_answer ask_revocation_reason.code "$reason_code"
      gpg_answer ask_revocation_reason.text "$reason_text"
      gpg_answer ask_revocation_reason.text ""
      gpg_answer ask_revocation_reason.okay y
    )
    gpg_drive "$answer_spec" "$SECRET_PASSPHRASE" --output "$certificate_file.tmp" --gen-revoke "$KEY_FPR" \
      || ui_die "Could not create the '$reason_text' revocation certificate"
    sed 's/^-----BEGIN PGP PUBLIC KEY BLOCK-----$/:&/' "$certificate_file.tmp" >"$certificate_file"
    rm -f "$certificate_file.tmp"
  done
  ui_ok "Revocation certificates: no reason, compromised, superseded, no longer used"
}

# Public key, wrapped secret keys, trust, SSH key, paper backup and key listing.
# Called by "generate" and "renew"; revocation certificates are created once,
# at generation (they revoke the primary key and stay valid after a renewal).
keygen_export_material() {
  gpg --armor --export "$KEY_FPR" >"$EXPORT_DIR/public-key.asc"
  gpg_with_passphrase --export-secret-keys "$KEY_FPR" 2>>"$LOG_FILE" | gpg_symmetric_wrap "$EXPORT_DIR/secret-keys.sym.asc"
  gpg_with_passphrase --export-secret-subkeys "$KEY_FPR" 2>>"$LOG_FILE" | gpg_symmetric_wrap "$EXPORT_DIR/secret-subkeys.sym.asc"
  [[ -s $EXPORT_DIR/secret-keys.sym.asc && -s $EXPORT_DIR/secret-subkeys.sym.asc ]] || ui_die "Secret key export failed"
  gpg --export-ownertrust >"$EXPORT_DIR/ownertrust.txt"
  if ! gpg --export-ssh-key "$KEY_FPR" >"$EXPORT_DIR/ssh-public-key.pub" 2>>"$LOG_FILE"; then
    rm -f "$EXPORT_DIR/ssh-public-key.pub"
  fi
  if command -v paperkey >/dev/null; then
    gpg_with_passphrase --no-armor --export-secret-keys "$KEY_FPR" 2>>"$LOG_FILE" \
      | paperkey --output "$EXPORT_DIR/paperkey.txt" || ui_warn "paperkey failed"
  else
    ui_warn "paperkey missing: no paper backup"
  fi
  {
    echo "# Key $KEY_FPR (0x${KEY_FPR: -16})"
    gpg --list-secret-keys --with-subkey-fingerprints --with-keygrip "$KEY_FPR"
  } >"$EXPORT_DIR/key-info.txt" 2>/dev/null
  export_refresh_checksums
}

# =============================================================================
# OpenPGP operations needing a secret PIN, through the yubikit Python API that
# ships with ykman. The PINs are read from file descriptor 3, so they never
# appear in a command line (visible to every process) nor in the environment.
# Only a smart card (CCID) connection is opened: OTP and FIDO are not touched.
# =============================================================================
readonly YK_OPENPGP_HELPER='
import sys
from ykman.device import list_all_devices
from yubikit.core.smartcard import SmartCardConnection
from yubikit.openpgp import KEY_REF, PIN_POLICY, UIF, OpenPgpSession

serial, operation, argument = int(sys.argv[1]), sys.argv[2], sys.argv[3]
with open(3) as secret_stream:
    secrets = secret_stream.read().split("\n")
devices = [device for device, info in list_all_devices([SmartCardConnection]) if info.serial == serial]
if len(devices) != 1:
    sys.exit("YubiKey %d not found" % serial)
with devices[0].open_connection(SmartCardConnection) as connection:
    session = OpenPgpSession(connection)
    if operation == "change-admin-pin":
        session.change_admin(secrets[0], secrets[1])
    elif operation == "change-pin":
        session.change_pin(secrets[0], secrets[1])
    elif operation == "set-reset-code":
        session.verify_admin(secrets[0])
        session.set_reset_code(secrets[1])
    elif operation == "set-touch":
        session.verify_admin(secrets[0])
        for key_ref in (KEY_REF.SIG, KEY_REF.DEC, KEY_REF.AUT):
            session.set_uif(key_ref, UIF[argument])
    elif operation == "set-signature-pin":
        session.verify_admin(secrets[0])
        session.set_signature_pin_policy(PIN_POLICY[argument])
    else:
        sys.exit("Unknown operation: " + operation)
'

yk_openpgp_secret() {  # yk_openpgp_secret SERIAL OPERATION ARGUMENT SECRET...
  local serial=$1 operation=$2 argument=$3
  shift 3
  python3 -I -c "$YK_OPENPGP_HELPER" "$serial" "$operation" "$argument" 3< <(printf '%s\n' "$@") >>"$LOG_FILE" 2>&1
}

# =============================================================================
# YubiKey provisioning
# =============================================================================
# Decides whether the connected YubiKey may be erased. Returns 1 to skip it.
provision_confirm_erase() {  # provision_confirm_erase SERIAL CONTENT_READABLE
  local serial=$1 content_readable=$2 reply
  if ((content_readable)) && yk_card_is_empty; then
    ui_ok "No OpenPGP key on this YubiKey: nothing will be lost."
    if ((!OPT_YES)) && ! ui_confirm "Reset and program YubiKey $serial?"; then
      ui_info "YubiKey $serial skipped"
      return 1
    fi
    return 0
  fi
  if ((content_readable)) && [[ $CARD_SLOT_FPRS == "$(gpg_expected_card_fprs)" ]]; then
    ui_ok "This YubiKey ALREADY holds the subkeys of key $KEY_FPR."
    if ((OPT_YES)); then
      ((OPT_FORCE)) && return 0
      ui_info "YubiKey $serial skipped (--force to reprogram it)"
      return 1
    fi
    ui_confirm "Reprogram it anyway (new PINs, settings)?" && return 0
    ui_info "YubiKey $serial skipped"
    return 1
  fi
  if ((content_readable)) && yk_card_holds_own_subkeys; then
    ui_ok "This YubiKey holds OLDER subkeys of key $KEY_FPR (revoked or replaced): reprogramming loses nothing."
    if ((!OPT_YES)) && ! ui_confirm "Reprogram YubiKey $serial with the current subkeys?"; then
      ui_info "YubiKey $serial skipped"
      return 1
    fi
    return 0
  fi
  if ((content_readable)); then
    ui_warn "This YubiKey holds OpenPGP keys that are NOT those of key $KEY_FPR."
    ui_warn "If they were generated on the YubiKey, they exist NOWHERE else:"
    ui_warn "erasing them is irreversible (no more signing or decrypting with them)."
  else
    ui_warn "Unreadable content: the YubiKey may hold keys."
  fi
  if ((OPT_YES)); then
    ((OPT_WIPE)) || ui_die "Erasure refused in -y mode: add --wipe to allow erasing existing keys."
    return 0
  fi
  reply=$(ui_prompt "To ERASE these keys, type 'ERASE $serial': ") || reply=""
  [[ $reply == "ERASE $serial" ]] && return 0
  ui_info "YubiKey $serial left untouched"
  return 1
}

# Optional cardholder data: name and login (--card-holder), language (--lang),
# public key URL (--url). Anyone can read them WITHOUT the PIN, so nothing is
# written by default: a lost YubiKey does not tell who owns it. They play no
# part in signing, decryption or SSH (the card is found by its fingerprints).
provision_card_attributes() {
  local ascii_name surname given_name answer_spec
  if ((!OPT_CARD_HOLDER)) && [[ -z $OPT_CARD_LANG && -z $OPT_CARD_URL ]]; then
    ui_ok "No cardholder data written: the YubiKey does not reveal who owns it"
    return 0
  fi
  answer_spec=$(gpg_answer cardedit.prompt admin)$'\n'
  if ((OPT_CARD_HOLDER)); then
    ascii_name=$(iconv -f UTF-8 -t ASCII//TRANSLIT <<<"$KEY_NAME" 2>/dev/null | tr -cd 'A-Za-z0-9 .-' || true)
    surname=${ascii_name##* }
    given_name=${ascii_name% *}
    if [[ $given_name == "$ascii_name" ]]; then given_name=""; fi
    answer_spec+=$(gpg_answer cardedit.prompt name)$'\n'
    answer_spec+=$(gpg_answer keygen.smartcard.surname "$surname")$'\n'
    answer_spec+=$(gpg_answer keygen.smartcard.givenname "$given_name")$'\n'
    answer_spec+=$(gpg_answer cardedit.prompt login)$'\n'
    answer_spec+=$(gpg_answer cardedit.change_login "$KEY_EMAIL")$'\n'
  fi
  if [[ -n $OPT_CARD_LANG ]]; then
    answer_spec+=$(gpg_answer cardedit.prompt lang)$'\n'
    answer_spec+=$(gpg_answer cardedit.change_lang "$OPT_CARD_LANG")$'\n'
  fi
  if [[ -n $OPT_CARD_URL ]]; then
    answer_spec+=$(gpg_answer cardedit.prompt url)$'\n'
    answer_spec+=$(gpg_answer cardedit.change_url "$OPT_CARD_URL")$'\n'
  fi
  answer_spec+=$(gpg_answer cardedit.prompt quit)
  if gpg_drive "$answer_spec" "$SECRET_ADMIN_PIN" --card-edit; then ui_ok "Cardholder information written"
  else ui_warn "Some cardholder information could not be written"; fi
}

# Moves the S/E/A subkeys of the (throwaway) keyring into the card slots.
# gpg-agent ignores its passphrase cache for keytocard and always asks for the
# subkey passphrase first (the key is decrypted before being written to the
# card); a later hidden prompt, if any, is the admin PIN.
provision_transfer_subkeys() {
  local transfer capability slot_number slot_label subkey_line subkey_index answer_spec
  for transfer in "s|1|Signature" "e|2|Encryption" "a|3|Authentication"; do
    IFS='|' read -r capability slot_number slot_label <<<"$transfer"
    subkey_line=$(gpg_subkey_line "$capability")
    [[ -n $subkey_line ]] || ui_die "No $slot_label subkey in the keyring"
    read -r subkey_index _ <<<"$subkey_line"
    answer_spec=$(
      gpg_answer keyedit.prompt "key $subkey_index"
      gpg_answer keyedit.prompt keytocard
      gpg_answer cardedit.genkeys.storekeytype "$slot_number"
      gpg_answer cardedit.genkeys.replace_key y
      gpg_answer passphrase.enter "$SECRET_PASSPHRASE"
      gpg_answer keyedit.prompt save
    )
    gpg_drive "$answer_spec" "$SECRET_ADMIN_PIN" --edit-key "$KEY_FPR" \
      || ui_die "keytocard ($slot_label) failed (see $LOG_FILE)"
    ui_ok "$slot_label subkey -> slot $slot_number"
  done
}

provision_yubikey() {  # provision_yubikey INDEX [TOTAL] ; returns 0 even when the YubiKey is skipped
  local yubikey_index=$1 yubikey_total=${2:-} serial device_info firmware content_readable=1
  local use_kdf=$OPT_KDF touch_policy=$OPT_TOUCH_POLICY card_home saved_gnupg_home
  local expected_fprs card_fprs touch_constant
  local -a ykman_openpgp expected_fpr_list

  serial=$(yk_wait_for_single "$yubikey_index" "$yubikey_total")
  device_info=$(ykman --device "$serial" info 2>>"$LOG_FILE") || ui_die "ykman info failed"
  firmware=$(sed -n 's/^Firmware version:[[:space:]]*//p' <<<"$device_info")
  ui_info "YubiKey $serial, firmware $firmware"
  grep -q 'OpenPGP' <<<"$device_info" || ui_die "No OpenPGP application on $serial"
  yk_print_advisories "$firmware"
  yk_supports "$firmware" rsa4096 || ui_die "Firmware $firmware: no RSA 4096 on this YubiKey (YubiKey 4 or 5 needed)."
  if ((use_kdf)) && ! yk_supports "$firmware" kdf; then
    ui_warn "Firmware $firmware: KDF not supported, skipped"
    use_kdf=0
  fi
  if [[ $touch_policy == cached* ]] && ! yk_supports "$firmware" cached; then
    touch_policy=${touch_policy/cached-fixed/fixed}
    touch_policy=${touch_policy/cached/on}
    ui_warn "Firmware $firmware: touch policy '$OPT_TOUCH_POLICY' not supported, using '$touch_policy'"
  fi

  ui_title "YubiKey $serial: current content"
  yk_inspect_card "$serial" || content_readable=0
  provision_confirm_erase "$serial" "$content_readable" || return 0

  ykman_openpgp=(ykman --device "$serial" openpgp)
  gpgconf --kill all >/dev/null 2>&1 || true

  ui_title "YubiKey $serial: reset"
  ui_warn "Resetting the OpenPGP application of YubiKey $serial (keys and PINs erased)."
  "${ykman_openpgp[@]}" reset --force >>"$LOG_FILE" 2>&1 || ui_die "OpenPGP reset failed"
  ui_ok "OpenPGP application reset"
  if [[ -n $OPT_PIN_RETRIES ]]; then
    # shellcheck disable=SC2086  # intended word splitting: "PIN RESET_CODE ADMIN_PIN"
    "${ykman_openpgp[@]}" access set-retries $OPT_PIN_RETRIES --admin-pin "$FACTORY_ADMIN_PIN" --force >>"$LOG_FILE" 2>&1 \
      || ui_die "set-retries failed"
    ui_ok "PIN retries: $OPT_PIN_RETRIES"
  fi

  # keytocard replaces local secret keys with "stubs": each YubiKey is
  # programmed from its own throwaway copy of the keyring.
  card_home=$(mktemp -d "$OPT_WORKDIR/card.XXXXXX")
  CLEANUP_DIRS+=("$card_home")
  cp -a "$GNUPG_HOME_DIR/." "$card_home/"
  printf 'allow-loopback-pinentry\n' >>"$card_home/gpg-agent.conf"
  saved_gnupg_home=$GNUPGHOME
  export GNUPGHOME=$card_home
  expected_fprs=$(gpg_expected_card_fprs)

  if ((use_kdf)); then
    gpg_drive "$(gpg_answer cardedit.prompt admin; gpg_answer cardedit.prompt kdf-setup; gpg_answer cardedit.prompt quit)" \
      "$FACTORY_ADMIN_PIN" --card-edit || ui_die "kdf-setup failed (see $LOG_FILE)"
    ui_ok "KDF enabled (PINs are no longer sent to the card in clear)"
  fi
  gpgconf --kill scdaemon >/dev/null 2>&1 || true

  ui_title "YubiKey $serial: PINs"
  yk_openpgp_secret "$serial" change-admin-pin - "$FACTORY_ADMIN_PIN" "$SECRET_ADMIN_PIN" \
    || ui_die "Could not change the admin PIN (see $LOG_FILE)"
  yk_openpgp_secret "$serial" change-pin - "$FACTORY_USER_PIN" "$SECRET_USER_PIN" \
    || ui_die "Could not change the user PIN (see $LOG_FILE)"
  if ((OPT_SET_RESET_CODE)); then
    yk_openpgp_secret "$serial" set-reset-code - "$SECRET_ADMIN_PIN" "$SECRET_RESET_CODE" \
      || ui_die "Could not set the reset code (see $LOG_FILE)"
  fi
  ui_ok "PINs changed"

  ui_title "YubiKey $serial: cardholder data"
  provision_card_attributes

  ui_title "YubiKey $serial: subkey transfer"
  provision_transfer_subkeys

  card_fprs=$(gpg --card-status --with-colons 2>>"$LOG_FILE" | awk -F: '$1 == "fpr" { print toupper($2 " " $3 " " $4) }')
  [[ $card_fprs == "$expected_fprs" ]] || ui_die "Verification failed: card=[$card_fprs] expected=[$expected_fprs]"
  ui_ok "Fingerprints verified on the card"

  gpgconf --kill all >/dev/null 2>&1 || true
  export GNUPGHOME=$saved_gnupg_home
  rm -rf -- "$card_home"

  if [[ $touch_policy != off ]]; then
    touch_constant=${touch_policy^^}
    yk_openpgp_secret "$serial" set-touch "${touch_constant//-/_}" "$SECRET_ADMIN_PIN" \
      || ui_die "Could not set the touch policy (see $LOG_FILE)"
    ui_ok "Touch required ($touch_policy) for sig/dec/aut"
    if [[ $touch_policy == *fixed ]]; then
      ui_info "'$touch_policy' cannot be relaxed, even with the admin PIN: to change it, run 'yubikey --force' again (OpenPGP reset)."
    fi
  fi

  if [[ $OPT_SIGNATURE_PIN == always ]]; then
    yk_openpgp_secret "$serial" set-signature-pin ALWAYS "$SECRET_ADMIN_PIN" \
      || ui_die "Could not set the signature PIN policy (see $LOG_FILE)"
    ui_ok "PIN required for every signature (stored on the YubiKey)"
  fi

  if ((OPT_DISABLE_OTP)); then
    if ykman --device "$serial" config usb --disable OTP --force >>"$LOG_FILE" 2>&1; then
      ui_ok "OTP interface disabled (no more accidental 'cccc…' strings)"
      sleep 2
    else
      ui_warn "Could not disable OTP"
    fi
  fi

  read -r -a expected_fpr_list <<<"$expected_fprs"
  printf '%s serial=%s firmware=%s algo=%s sig=%s enc=%s aut=%s touch=%s kdf=%s signature_pin=%s\n' \
    "$(util_utc_now)" "$serial" "$firmware" "$KEY_ALGO" \
    "${expected_fpr_list[0]}" "${expected_fpr_list[1]}" "${expected_fpr_list[2]}" \
    "$touch_policy" "$use_kdf" "$OPT_SIGNATURE_PIN" >>"$CARDS_LOG"
  PROVISIONED_COUNT=$((PROVISIONED_COUNT + 1))
  SESSION_SERIALS+=("$serial")
  ui_ok "YubiKey $serial ready"
}

# =============================================================================
# Revocation reasons (revoke, rotate)
#   gpg menu codes: 1 = compromised (0x02), 2 = superseded (0x01),
#   3 = no longer used (0x03); certificate files from keygen_create_revocations.
# =============================================================================
revocation_reason_code() {  # revocation_reason_code REASON -> gpg menu code
  case $1 in
    compromised)    printf '1' ;;
    superseded)     printf '2' ;;
    no-longer-used) printf '3' ;;
    *)              return 1 ;;
  esac
}

revocation_reason_text() {  # revocation_reason_text REASON -> human text
  case $1 in
    compromised)    printf 'Key compromised' ;;
    superseded)     printf 'Key superseded' ;;
    no-longer-used) printf 'Key no longer used' ;;
  esac
}

revocation_reason_menu() {  # revocation_reason_menu DEFAULT_CHOICE -> sets OPT_REASON
  local default_choice=$1 reply
  {
    printf '\n  Reason:\n'
    printf '   1) compromised     the secret key or a YubiKey holding it may be in other hands\n'
    printf '   2) superseded      replaced by a new key\n'
    printf '   3) no-longer-used  the key is retired\n\n'
  } >&2
  while :; do
    reply=$(ui_prompt "  Your choice [$default_choice]: ") || ui_die "No terminal (use --reason)"
    case ${reply:-$default_choice} in
      1|compromised)    OPT_REASON=compromised; break ;;
      2|superseded)     OPT_REASON=superseded; break ;;
      3|no-longer-used) OPT_REASON=no-longer-used; break ;;
      *)                ui_warn "Answer 1, 2 or 3." ;;
    esac
  done
}

# True when every filled card slot holds a subkey of the working key (an older,
# revoked or replaced one): reprogramming such a YubiKey loses nothing.
yk_card_holds_own_subkeys() {
  local own_fprs slot_fpr filled=0
  own_fprs=$(gpg --with-colons --list-keys "$KEY_FPR" 2>/dev/null | awk -F: '$1 == "sub" { in_sub = 1; next } $1 == "fpr" && in_sub { print $10; in_sub = 0 }')
  for slot_fpr in $CARD_SLOT_FPRS; do
    [[ $slot_fpr == - ]] && continue
    filled=1
    grep -qx "$slot_fpr" <<<"$own_fprs" || return 1
  done
  ((filled))
}

# =============================================================================
# Backup bundle
# =============================================================================
backup_write_readme() {  # backup_write_readme FILE
  local readme_file=$1 alias_address identities="- $KEY_NAME <$KEY_EMAIL> (primary)"
  for alias_address in "${KEY_ALIASES[@]}"; do identities+=$'\n'"- $KEY_NAME <$alias_address>"; done
  cat >"$readme_file" <<README
# YubiForge — backup of OpenPGP key 0x${KEY_FPR: -16}

Created on $(util_utc_now) by YubiForge $VERSION.

- Fingerprint: \`$KEY_FPR\`
- Algorithm: $KEY_ALGO — Certify primary (expiration: $KEY_PRIMARY_EXPIRE),
  Sign / Encrypt / Authenticate subkeys (expiration: $KEY_SUBKEY_EXPIRE)
- Protection profile: ${KEY_PROTECTION:-maximum} (reused by 'yubikey'; see --protection)
- Identities:
$identities

## Content

| File | Purpose | Sensitive |
|---|---|---|
| keys/public-key.asc | public key (to publish) | no |
| keys/secret-keys.sym.asc | primary + subkeys; AES-256 / SHA-512 S2K envelope with the passphrase | **YES** |
| keys/secret-subkeys.sym.asc | subkeys only (no primary), same envelope | **YES** |
| keys/revocation-*.asc | revocation certificates (no reason / compromised / superseded / no longer used) | **YES** |
| keys/paperkey.txt | primary secret in paper format (protected by the passphrase) | **YES** |
| keys/ownertrust.txt | trust database | no |
| keys/ssh-public-key.pub | SSH public key (Authenticate subkey) | no |
| config/ | gpg.conf, gpg-agent.conf, scdaemon.conf of the generation environment | no |
| daily-config/ | hardened configuration for the daily workstation (SSH via YubiKey) | no |
| params.conf | parameters read back by the script | no |
| cards.log | YubiKeys already provisioned (serial, firmware, fingerprints) | no |
| entropy-report.txt | entropy status at generation time | no |
| choices-report.txt | summary of the choices made at generation (GOOD / FAIR / WEAK) | no |
| audit-report.txt | key compliance audit | no |
| tools/$SCRIPT_NAME | the script that was used | no |
| tools/VERSIONS.txt | tool versions at backup time | no |

The passphrase and the PINs are **not** in this folder, nor the secrets sheet
written by 'yubikey' (\`secrets-*.txt\`). Keep this folder on encrypted media
(LUKS), in at least two copies, offline, and the passphrase and PINs
separately (on paper, or on another encrypted medium kept elsewhere).

## Authenticity: check before use

\`SHA256SUMS\` lists every file; \`SHA256SUMS.sig\` is its signature by the key's
signing subkey. 'restore', 'revoke' and 'workstation' check both (and refuse a
changed or added file). To check by hand, without trusting any script of this
folder:

\`\`\`sh
export GNUPGHOME=\$(mktemp -d)
gpg --import keys/public-key.asc
gpg --verify SHA256SUMS.sig SHA256SUMS   # "Good signature"; the PRIMARY key fingerprint
                                         # must be the one on your secrets sheet
sha256sum -c SHA256SUMS
\`\`\`
Key fingerprint: \`$KEY_FPR\`. A signature only proves the origin: an attacker
could still put back an OLDER genuine backup (check the date).

## Adding a YubiKey later

\`\`\`sh
# On the CONNECTED machine (Debian 13 or Ubuntu 26.04):
cp tools/$SCRIPT_NAME ~/ && chmod +x ~/$SCRIPT_NAME   # needs an executable filesystem
~/$SCRIPT_NAME setup
# Then OFFLINE:
~/$SCRIPT_NAME cards                 # the new YubiKey must support $KEY_ALGO
~/$SCRIPT_NAME restore --from "\$PWD"
~/$SCRIPT_NAME yubikey               # the new YubiKey receives the same subkeys
~/$SCRIPT_NAME backup --dest <encrypted media>   # updates cards.log
\`\`\`

## Last resort: rebuilding the key from the paper backup

If every copy of this folder is lost, \`keys/paperkey.txt\` (printed) and the
public key (from a keyserver or \`keys/public-key.asc\`) are enough. Type the
paper back into a text file (each line has a checksum: a typo is detected),
then, OFFLINE on Debian 13 or Ubuntu 26.04 with \`paperkey\` and \`gnupg\` installed:

\`\`\`sh
export GNUPGHOME=\$(mktemp -d -p /dev/shm)
gpg --dearmor < public-key.asc > public.gpg
paperkey --pubring public.gpg --secrets paperkey.txt --output secret.gpg
gpg --import secret.gpg          # asks for the passphrase
gpg -K                           # "sec" (not "sec#"): the primary key is back
gpg --export-secret-keys > /dev/null   # asks for the passphrase; must succeed
\`\`\`
Then export the keys and rebuild a backup folder (or run 'generate' again for
a new key if you prefer to retire this one).

## A YubiKey is lost or stolen

Its subkeys stay protected by the PIN (blocked after 3 wrong tries) and the
touch requirement, but someone else now holds a copy: replace them.

\`\`\`sh
~/$SCRIPT_NAME restore --from "\$PWD"           # OFFLINE
~/$SCRIPT_NAME rotate                           # revokes the subkeys, creates new ones
~/$SCRIPT_NAME backup --dest <encrypted media>
~/$SCRIPT_NAME yubikey                          # reprogram every remaining YubiKey
\`\`\`
Then publish the new \`keys/public-key.asc\`: the old subkeys show as revoked.

## Revoking the whole key

Only when the primary key itself is compromised or the identity is retired
(no passphrase needed):

\`\`\`sh
~/$SCRIPT_NAME revoke --from "\$PWD" --reason compromised   # or superseded, no-longer-used
\`\`\`
It writes the revoked public key to publish. Manual alternative: remove the
leading ":" from the \`-----BEGIN PGP PUBLIC KEY BLOCK-----\` line of
\`keys/revocation-1-compromised.asc\`, import it with gpg and republish the key.

## Setting up the daily workstation

\`\`\`sh
# On the daily machine (connected), as your own user:
~/$SCRIPT_NAME workstation --from "\$PWD"     # --git to sign git commits
\`\`\`
It installs GnuPG and a pinentry, writes the daily configuration, imports the
PUBLIC key only, links the YubiKey, enables SSH through gpg-agent, and explains
how to use the key in Thunderbird. It only reads \`SHA256SUMS\`, \`SHA256SUMS.sig\`,
\`params.conf\`, \`keys/public-key.asc\`, \`keys/ssh-public-key.pub\` and
\`daily-config/scdaemon.conf\`: copying just those (with \`tools/$SCRIPT_NAME\`)
keeps the secret files away from that machine.

## Using several YubiKeys on the daily workstation

See \`daily-config/README.txt\`. When switching YubiKeys:
\`gpg-connect-agent "scd serialno" "learn --force" /bye\`

## Extending the expiration (primary key and subkeys)

\`\`\`sh
~/$SCRIPT_NAME restore --from "\$PWD"
~/$SCRIPT_NAME renew --expire 2y                  # new self-signatures, exports and audit
~/$SCRIPT_NAME backup --dest <encrypted media>   # the old backup keeps the old dates
\`\`\`
Then send the new \`keys/public-key.asc\` to your contacts (and wherever you shared it) and import
it on every workstation. Expiration is a property of the public key: the
YubiKeys do not need reprogramming.
README
}

# =============================================================================
# Smart card access (pcscd + polkit)
#   On Debian, pcscd asks polkit before serving a client, and the default
#   policy only allows *active local* sessions: SSH or inactive sessions see
#   no YubiKey at all ("PC/SC not available").
# =============================================================================
readonly PCSC_POLKIT_POLICY="/usr/share/polkit-1/actions/org.debian.pcsc-lite.policy"
readonly PCSC_POLKIT_RULE="/etc/polkit-1/rules.d/50-yubiforge-pcsc.rules"

# Grants the invoking user smart card access outside an active local session.
setup_pcsc_access() {  # setup_pcsc_access SUDO_PREFIX
  local sudo_prefix=$1 target_user=${SUDO_USER:-${USER:-}}
  [[ -f $PCSC_POLKIT_POLICY && -d /etc/polkit-1/rules.d ]] || return 0
  [[ -n $target_user && $target_user != root && $target_user =~ ^[a-z_][a-z0-9_-]*$ ]] || return 0
  # Written aside, made world-readable (polkitd runs as its own user and the
  # script's umask is 077), then moved in place so polkitd reloads it at once.
  $sudo_prefix tee "$PCSC_POLKIT_RULE.new" >/dev/null <<RULE
// YubiForge: let "$target_user" use smart cards (pcscd) outside an active
// local session (SSH, inactive session). Remove this file to revert.
polkit.addRule(function(action, subject) {
  if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
       action.id == "org.debian.pcsc-lite.access_card") &&
      subject.user == "$target_user") {
    return polkit.Result.YES;
  }
});
RULE
  $sudo_prefix chmod 0644 "$PCSC_POLKIT_RULE.new"
  $sudo_prefix mv -f "$PCSC_POLKIT_RULE.new" "$PCSC_POLKIT_RULE"
  sleep 1
  if yk_pcsc_refused; then
    ui_warn "polkit rule installed but not active yet: sudo systemctl restart polkit"
  else
    ui_ok "polkit: $target_user may use smart cards outside an active local session ($PCSC_POLKIT_RULE)"
  fi
}

# True when ykman cannot reach pcscd (usually refused by polkit).
yk_pcsc_refused() {
  command -v ykman >/dev/null || return 1
  ykman list 2>&1 >/dev/null | grep -q 'PC/SC not available'
}

yk_explain_pcsc_refusal() {
  ui_warn "Smart card access refused: pcscd (polkit) only serves active local sessions by default."
  ui_warn "  Run '$SCRIPT_NAME setup' (installs a polkit rule for this user) or log in on the local console."
}

# =============================================================================
# Commands
# =============================================================================
# Udev rules installed by the packages (libccid) only apply to devices plugged
# in afterwards. Ubuntu's pcscd runs as user "pcscd" and cannot open a YubiKey
# that was already connected during the installation: re-apply the rules.
setup_refresh_connected_yubikeys() {  # setup_refresh_connected_yubikeys SUDO_PREFIX
  local sudo_prefix=$1
  command -v udevadm >/dev/null || return 0
  $sudo_prefix udevadm trigger --subsystem-match=usb --attr-match=idVendor=1050 --action=add >/dev/null 2>&1 || true
  $sudo_prefix udevadm settle >/dev/null 2>&1 || true
  $sudo_prefix systemctl try-restart pcscd.service >/dev/null 2>&1 || true
}

cmd_setup() {
  local os_id="" os_version="" sudo_prefix="" missing_tool=0 tool_name libexec_dir gpg_version yubikey_list

  ui_title "System"
  # Parsed, not sourced: os-release defines variables such as VERSION.
  if [[ -r /etc/os-release ]]; then
    os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
    os_version=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
  fi
  if [[ $os_id == debian && $os_version == 13 ]]; then ui_ok "Debian 13 ($(cat /etc/debian_version))"
  elif [[ $os_id == ubuntu && $os_version == 26.04 ]]; then ui_ok "Ubuntu 26.04 LTS"
  else ui_warn "Unsupported system: ${os_id:-unknown} ${os_version:-} (tested: Debian 13, Ubuntu 26.04)"; fi
  if ((EUID != 0)); then sudo_prefix="sudo"; fi

  if ((OPT_NO_INSTALL)); then
    ui_info "Package installation skipped (--no-install)"
  else
    ui_title "Packages"
    util_is_online || ui_die "No network: 'setup' must run BEFORE going offline (reconnect: nmcli networking on && nmcli radio all on; or use --no-install)"
    ui_info "Installing: ${REQUIRED_PACKAGES[*]}"
    $sudo_prefix apt-get update
    $sudo_prefix env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${REQUIRED_PACKAGES[@]}"
    if $sudo_prefix systemctl enable --now pcscd.socket >/dev/null 2>&1; then ui_ok "pcscd.socket enabled"
    else ui_warn "Could not enable pcscd.socket"; fi
    setup_pcsc_access "$sudo_prefix"
    setup_refresh_connected_yubikeys "$sudo_prefix"
  fi

  ui_title "Tools"
  for tool_name in gpg gpg-agent gpgconf gpg-connect-agent ykman paperkey od stdbuf iconv; do
    if command -v "$tool_name" >/dev/null; then ui_ok "$tool_name"
    else ui_warn "$tool_name missing"; missing_tool=1; fi
  done
  if command -v sq >/dev/null; then ui_ok "sq (Sequoia key linter)"; else ui_warn "sq missing (external audit disabled)"; fi
  libexec_dir=$(gpgconf --list-dirs libexecdir 2>/dev/null || true)
  if [[ -x $libexec_dir/scdaemon ]]; then ui_ok "scdaemon"
  else ui_warn "scdaemon missing"; missing_tool=1; fi
  gpg_version=$(gpg --version | awk 'NR == 1 { print $3 }')
  if util_version_ge "$gpg_version" 2.2.0; then ui_ok "GnuPG $gpg_version"
  else ui_warn "GnuPG $gpg_version is too old (>= 2.2 required)"; missing_tool=1; fi
  if command -v ykman >/dev/null; then ui_ok "ykman $(ykman --version 2>/dev/null | awk '{print $NF}')"; fi
  if systemctl is-active --quiet pcscd.socket 2>/dev/null || systemctl is-active --quiet pcscd 2>/dev/null; then
    ui_ok "pcscd active"
  else
    ui_warn "pcscd inactive (sudo systemctl enable --now pcscd.socket)"
  fi

  entropy_diagnose

  ui_title "Isolation (check again once disconnected)"
  if util_swap_active; then ui_warn "Swap enabled ($(util_swap_devices)): disable it before 'generate' (sudo swapoff -a), it is refused otherwise"
  else ui_ok "No swap"; fi
  if [[ $(util_fs_type /dev/shm) == tmpfs ]]; then ui_ok "/dev/shm is a tmpfs (work happens in RAM)"
  else ui_warn "/dev/shm is not a tmpfs"; fi
  if util_ptrace_open; then ui_warn "ptrace_scope is 0: processes of your user can read each other's memory. Before 'generate': sudo sysctl kernel.yama.ptrace_scope=1"
  else ui_ok "ptrace restricted (Yama ptrace_scope >= 1)"; fi
  ui_info "Clock (UTC): $(date -u '+%F %H:%M') — it becomes the creation date of the key: check it once offline."
  if util_logout_erases_workdir; then
    ui_info "Logging out erases $OPT_WORKDIR (systemd RemoveIPC): stay logged in until 'backup' is done."
  fi
  if util_is_online; then
    ui_info "Machine is online: expected for setup. Disconnect it before 'generate' (which offers to do it):"
    ui_info "  nmcli networking off && nmcli radio all off   (kept after a reboot), or unplug the cable and turn Wi-Fi off."
  else ui_ok "Machine is offline"; fi

  ui_title "YubiKey"
  if command -v ykman >/dev/null; then
    yubikey_list=$(ykman list 2>/dev/null || true)
    if [[ -n $yubikey_list ]]; then printf '  %s\n' "$yubikey_list" >&2
    elif yk_pcsc_refused; then yk_explain_pcsc_refusal
    else ui_info "No YubiKey detected"; fi
  fi
  if ((missing_tool)); then ui_die "Missing prerequisites"; fi
  ui_ok "Prerequisites OK. Next steps, OFFLINE: $SCRIPT_NAME cards, then $SCRIPT_NAME generate"
}

cmd_entropy() {
  if [[ -d $OPT_WORKDIR/logs ]]; then LOG_FILE="$OPT_WORKDIR/logs/$(date +%Y%m%d-%H%M%S)-entropy.log"; fi
  entropy_diagnose
  entropy_collect_all
}

cmd_cards() {
  local scan_lines serial firmware model
  util_require_commands ykman
  ui_title "Compatibility of connected YubiKeys"
  scan_lines=$(yk_scan)
  if [[ -z $scan_lines ]]; then
    if yk_pcsc_refused; then yk_explain_pcsc_refusal; ui_die "No access to smart cards"; fi
    ui_info "No YubiKey detected. Plug them in (all at once, or one after another, re-running 'cards')."
    return 0
  fi
  printf '  %s %s %s %s %s %s\n' "$(ui_pad Serial 10)" "$(ui_pad Firmware 9)" "$(ui_pad Model 24)" \
    "$(ui_pad RSA4096 8)" "$(ui_pad KDF 4)" "Cached touch" >&2
  while IFS='|' read -r serial firmware model _; do
    printf '  %s %s %s %s %s %s\n' "$(ui_pad "$serial" 10)" "$(ui_pad "$firmware" 9)" "$(ui_pad "$model" 24)" \
      "$(ui_pad "$(yk_yes_no "$firmware" rsa4096)" 8)" \
      "$(ui_pad "$(yk_yes_no "$firmware" kdf)" 4)" "$(yk_yes_no "$firmware" cached)" >&2
    yk_print_advisories "$firmware"
  done <<<"$scan_lines"
  echo >&2
  ui_info "Every YubiKey receives the same RSA 4096 subkeys."

  if [[ $(grep -c . <<<"$scan_lines") -ne 1 ]]; then
    ui_info "To see the keys already present, connect one YubiKey at a time and re-run 'cards'."
    return 0
  fi
  ui_title "OpenPGP content"
  yk_inspect_card "${scan_lines%%|*}" || return 0
  if yk_card_is_empty; then
    ui_ok "No OpenPGP key: blank YubiKey"
  elif [[ -f $STATE_FILE ]]; then
    state_read "$STATE_FILE"
    if [[ $CARD_SLOT_FPRS == "$(gpg_expected_card_fprs)" ]]; then ui_ok "Holds the subkeys of the working key $KEY_FPR"
    else ui_warn "Holds keys other than those of the working key $KEY_FPR"; fi
  else
    ui_warn "This YubiKey already holds OpenPGP keys"
  fi
}

cmd_generate() {
  local alias_address primary_algorithm sign_algorithm encrypt_algorithm

  validate_key_parameters
  workdir_init
  if workdir_has_key; then
    ((OPT_FORCE)) || ui_die "$OPT_WORKDIR already holds a key. Use --force to overwrite it (after backing it up!)."
    workdir_clear_key
  fi
  guard_offline

  entropy_diagnose
  [[ $ENTROPY_VERDICT != FAIL ]] || ui_die "Insufficient entropy: generation refused."
  if [[ $ENTROPY_VERDICT == WARNING ]] && ((!OPT_YES)); then
    ui_confirm "Status WARNING: continue?" || ui_die "Aborted."
  fi

  ui_title "YubiKeys"
  yubikey_plan

  ui_title "Algorithm"
  algo_resolve

  ui_title "Protection level"
  protection_resolve generate

  ui_title "Key validity"
  validity_ask

  entropy_collect_all

  summary_confirm

  gpgconf_write_generation "$GNUPG_HOME_DIR"
  secret_new_passphrase

  primary_algorithm=rsa4096 sign_algorithm=rsa4096 encrypt_algorithm=rsa4096

  ui_title "Generation"
  gpg_with_passphrase --quick-generate-key "$KEY_NAME <$KEY_EMAIL>" "$primary_algorithm" cert "$KEY_PRIMARY_EXPIRE" 2>>"$LOG_FILE"
  KEY_FPR=$(gpg --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
  [[ $KEY_FPR =~ ^[0-9A-F]{40}$ ]] || ui_die "Could not read the fingerprint"
  ui_ok "Primary key: $KEY_FPR"

  for alias_address in "${KEY_ALIASES[@]}"; do
    gpg_with_passphrase --quick-add-uid "$KEY_FPR" "$KEY_NAME <$alias_address>" 2>>"$LOG_FILE"
    ui_ok "UID added: $alias_address"
  done
  if ((${#KEY_ALIASES[@]})); then
    gpg_with_passphrase --quick-set-primary-uid "$KEY_FPR" "$KEY_NAME <$KEY_EMAIL>" 2>>"$LOG_FILE"
  fi

  gpg_with_passphrase --quick-add-key "$KEY_FPR" "$sign_algorithm" sign "$KEY_SUBKEY_EXPIRE" 2>>"$LOG_FILE"
  ui_ok "Sign subkey ($sign_algorithm)"
  gpg_with_passphrase --quick-add-key "$KEY_FPR" "$encrypt_algorithm" encr "$KEY_SUBKEY_EXPIRE" 2>>"$LOG_FILE"
  ui_ok "Encrypt subkey ($encrypt_algorithm)"
  gpg_with_passphrase --quick-add-key "$KEY_FPR" "$sign_algorithm" auth "$KEY_SUBKEY_EXPIRE" 2>>"$LOG_FILE"
  ui_ok "Authenticate subkey ($sign_algorithm)"

  state_write
  keygen_export_material
  keygen_create_revocations
  printf '%s' "$ENTROPY_REPORT" >"$EXPORT_DIR/entropy-report.txt"
  case $PASSPHRASE_ORIGIN in
    random) SUMMARY_REPORT+="GOOD  Passphrase             random, 150 bits"$'\n' ;;
    typed)  SUMMARY_REPORT+="INFO  Passphrase             chosen by the user (>= 20 characters; it alone protects paperkey.txt)"$'\n' ;;
    *)      SUMMARY_REPORT+="INFO  Passphrase             read from a file"$'\n' ;;
  esac
  printf '%s' "$SUMMARY_REPORT" >"$EXPORT_DIR/choices-report.txt"
  gpgconf_write_daily "$EXPORT_DIR/daily-config"
  gpgconf --kill gpg-agent

  audit_key || ui_warn "The audit reports issues: see above."
  export_refresh_checksums

  ui_title "Result"
  gpg --list-keys "$KEY_FPR" >&2
  ui_ok "Exports in $EXPORT_DIR"
  ui_info "Next steps: '$SCRIPT_NAME backup --dest <encrypted media>' then '$SCRIPT_NAME yubikey' ($KEY_YUBIKEY_COUNT YubiKeys)"
  ui_logout_warning
}

# Extends the expiration of the primary key (unless created without one) and
# of every subkey, and refreshes all exports. The
# YubiKeys keep working: only the self-signatures (public key) change.
cmd_renew() {
  # Command-line values, read before state_load replaces them with the stored ones.
  local requested_subkey_period=$KEY_SUBKEY_EXPIRE requested_primary_period=$KEY_PRIMARY_EXPIRE
  local subkey_period primary_period
  local -a renewable_fprs
  workdir_init
  state_load
  # Without options, each key is renewed for the validity chosen at generation.
  subkey_period=$KEY_SUBKEY_EXPIRE
  primary_period=$KEY_PRIMARY_EXPIRE
  if ((OPT_SUBKEY_EXPIRE_GIVEN)); then subkey_period=$requested_subkey_period; fi
  if ((OPT_PRIMARY_EXPIRE_GIVEN)); then primary_period=$requested_primary_period; fi
  guard_offline
  if ! validate_duration "$subkey_period" || [[ $subkey_period == never ]]; then
    ui_die "--expire: a duration such as 2y, 18m or 730d"
  fi
  validate_duration "$primary_period" || ui_die "--primary-expire: a duration such as 5y"
  secret_ask_passphrase
  secret_verify_passphrase

  ui_title "Renewal"
  # A primary key without expiration keeps it (explicit choice at generation).
  if [[ $primary_period != never ]]; then
    gpg_with_passphrase --quick-set-expire "$KEY_FPR" "$primary_period" 2>>"$LOG_FILE" \
      || ui_die "Could not extend the primary key expiration"
    ui_ok "Primary key now expires in $primary_period"
  fi
  KEY_PRIMARY_EXPIRE=$primary_period
  # Every subkey that is not revoked, expired ones included: '*' would only
  # select the subkeys that are still valid and skip the expired ones.
  mapfile -t renewable_fprs < <(gpg_subkey_table | awk '$3 != "r" { print $5 }')
  ((${#renewable_fprs[@]})) || ui_die "No subkey to renew (all revoked: use 'rotate')"
  gpg_with_passphrase --quick-set-expire "$KEY_FPR" "$subkey_period" "${renewable_fprs[@]}" 2>>"$LOG_FILE" \
    || ui_die "Could not extend the subkey expiration"
  if gpg_subkey_table | awk '$3 == "e"' | grep -q .; then
    ui_die "Some subkeys are still expired after renewal (see $LOG_FILE)"
  fi
  KEY_SUBKEY_EXPIRE=$subkey_period
  state_write
  ui_ok "Subkeys now expire in $subkey_period (${#renewable_fprs[@]} subkeys)"
  gpg --list-keys "$KEY_FPR" 2>/dev/null | grep -E '^(pub|sub)' >&2 || true

  keygen_export_material
  gpgconf --kill gpg-agent
  audit_key || ui_warn "The audit reports issues: see above."
  export_refresh_checksums
  ui_info "Next steps: '$SCRIPT_NAME backup --dest <encrypted media>', then publish $EXPORT_DIR/public-key.asc"
  ui_logout_warning
  ui_info "The YubiKeys do not need reprogramming."
}

# Adds identities (e-mail addresses) to the key, or revokes some. A revoked
# identity cannot be erased from the copies others already have: it shows as
# revoked once they import the updated public key. The primary address stays.
# The YubiKeys need no change (identities only live in the public key).
cmd_alias() {
  local alias_address existing kept_alias lowered
  local -a kept_aliases=()
  workdir_init
  state_load
  guard_offline
  ((${#OPT_ALIAS_ADD[@]} + ${#OPT_ALIAS_REMOVE[@]})) || ui_die "Nothing to do: use --add ADDRESS and/or --remove ADDRESS"
  for alias_address in "${OPT_ALIAS_ADD[@]}"; do
    validate_email "$alias_address" || ui_die "Invalid address: $alias_address"
    lowered=${alias_address,,}
    [[ $lowered != "${KEY_EMAIL,,}" ]] || ui_die "$alias_address is already the primary address"
    for existing in "${KEY_ALIASES[@]}"; do
      [[ ${existing,,} != "$lowered" ]] || ui_die "$alias_address is already an identity of this key"
    done
  done
  for alias_address in "${OPT_ALIAS_REMOVE[@]}"; do
    [[ ${alias_address,,} != "${KEY_EMAIL,,}" ]] || ui_die "The primary address $KEY_EMAIL cannot be removed"
    existing=""
    for kept_alias in "${KEY_ALIASES[@]}"; do [[ ${kept_alias,,} == "${alias_address,,}" ]] && existing=$kept_alias; done
    [[ -n $existing ]] || ui_die "$alias_address is not an alias of this key (aliases: ${KEY_ALIASES[*]:-none})"
  done
  ui_title "Identities of key $KEY_FPR"
  for alias_address in "${OPT_ALIAS_ADD[@]}"; do ui_info "Add:    $KEY_NAME <$alias_address>"; done
  for alias_address in "${OPT_ALIAS_REMOVE[@]}"; do ui_info "Revoke: $KEY_NAME <$alias_address> (stays visible as revoked)"; done
  ui_confirm "Apply these changes?" || ui_die "Aborted: nothing was changed."
  secret_ask_passphrase
  secret_verify_passphrase

  for alias_address in "${OPT_ALIAS_ADD[@]}"; do
    gpg_with_passphrase --quick-add-uid "$KEY_FPR" "$KEY_NAME <$alias_address>" 2>>"$LOG_FILE" \
      || ui_die "Could not add $alias_address (see $LOG_FILE)"
    KEY_ALIASES+=("$alias_address")
    ui_ok "Identity added: $alias_address"
  done
  for alias_address in "${OPT_ALIAS_REMOVE[@]}"; do
    for kept_alias in "${KEY_ALIASES[@]}"; do
      [[ ${kept_alias,,} == "${alias_address,,}" ]] && existing=$kept_alias
    done
    gpg_with_passphrase --quick-revoke-uid "$KEY_FPR" "$KEY_NAME <$existing>" 2>>"$LOG_FILE" \
      || ui_die "Could not revoke $alias_address (see $LOG_FILE)"
    ui_ok "Identity revoked: $existing"
  done
  for kept_alias in "${KEY_ALIASES[@]}"; do
    lowered=${kept_alias,,}
    existing=0
    for alias_address in "${OPT_ALIAS_REMOVE[@]}"; do [[ ${alias_address,,} == "$lowered" ]] && existing=1; done
    ((existing)) || kept_aliases+=("$kept_alias")
  done
  KEY_ALIASES=("${kept_aliases[@]}")
  # The primary address stays the primary identity.
  gpg_with_passphrase --quick-set-primary-uid "$KEY_FPR" "$KEY_NAME <$KEY_EMAIL>" 2>>"$LOG_FILE" || true
  state_write
  keygen_export_material
  gpgconf --kill gpg-agent
  audit_key || ui_warn "The audit reports issues: see above."
  export_refresh_checksums
  gpg --list-keys "$KEY_FPR" 2>/dev/null | grep -E '^uid' >&2 || true
  ui_title "Next steps"
  ui_info "1. '$SCRIPT_NAME backup --dest <encrypted media>' (the previous backup has the old identities)."
  ui_info "2. Send $EXPORT_DIR/public-key.asc to your contacts and import it on every workstation."
  ui_info "The YubiKeys need no change."
}

cmd_audit() {
  workdir_init
  state_load
  audit_key || exit 1
}

cmd_yubikey() {
  local yubikey_index=1 planned_count
  workdir_init
  state_load
  util_require_commands ykman gpg-connect-agent iconv
  guard_offline
  [[ -z $OPT_PIN_RETRIES || $OPT_PIN_RETRIES =~ ^[0-9]+\ [0-9]+\ [0-9]+$ ]] || ui_die "--pin-retries expects \"PIN RESET_CODE ADMIN_PIN\""
  [[ -z $OPT_COUNT || $OPT_COUNT =~ ^[1-9][0-9]*$ ]] || ui_die "--count must be an integer >= 1"

  ui_info "Key: $KEY_FPR ($KEY_NAME <$KEY_EMAIL>)"
  protection_resolve yubikey
  secret_ask_passphrase
  secret_verify_passphrase
  secret_ask_pins

  # Number of YubiKeys: --count, else the number planned at generation,
  # else asked after each one (or 1 in -y mode).
  planned_count=${OPT_COUNT:-$KEY_YUBIKEY_COUNT}
  if [[ -z $planned_count ]] && ((OPT_YES)); then planned_count=1; fi
  if [[ -n $planned_count ]]; then ui_info "YubiKeys to program: $planned_count"; fi
  while :; do
    provision_yubikey "$yubikey_index" "$planned_count"
    if [[ -n $planned_count ]]; then
      ((yubikey_index >= planned_count)) && break
    else
      ui_confirm "Provision another YubiKey?" || break
    fi
    yubikey_index=$((yubikey_index + 1))
  done

  ui_title "Done"
  if ((PROVISIONED_COUNT == 0)); then ui_info "No YubiKey was programmed."; return 0; fi
  printf '\n  User PIN   : %s\n  Admin PIN  : %s\n' "$SECRET_USER_PIN" "$SECRET_ADMIN_PIN" >/dev/tty
  if ((OPT_SET_RESET_CODE)); then printf '  Reset code : %s\n' "$SECRET_RESET_CODE" >/dev/tty; fi
  printf '  (identical on the %d YubiKey(s) programmed in this session: write them down)\n\n' "$PROVISIONED_COUNT" >/dev/tty
  if ((!OPT_YES)); then
    ui_prompt "Press Enter once they are written down (the screen and its scrollback are then cleared)… " >/dev/null || true
    ui_clear_screen
  fi
  if ((OPT_SECRETS_SHEET)); then secret_write_sheet; fi
  if (($(grep -c 'serial=' "$CARDS_LOG" 2>/dev/null || true) < 2)); then
    ui_warn "Only one YubiKey holds this key so far: program a second one and keep it in a safe place."
  fi
  ui_info "Run 'backup' again to record the new YubiKeys (cards.log) in the backup."
  if util_logout_erases_workdir; then
    ui_warn "Do not log out before 'backup' is done and the secrets sheet is stored: the system erases $OPT_WORKDIR at logout."
  fi
  ui_info "On the daily workstation: see daily-config/README.txt in the backup."
}

# Fingerprints held by the connected YubiKey ("sig enc aut", uppercase; empty
# without YubiKey), read in a throwaway GnuPG home: nothing is changed.
yk_connected_card_fprs() {
  local card_home
  command -v ykman >/dev/null && [[ -n "$(ykman list --serials 2>/dev/null)" ]] || return 0
  card_home=$(mktemp -d -p /dev/shm yubiforge-inspect.XXXXXX)
  CLEANUP_DIRS+=("$card_home")
  gpgconf_scdaemon_content >"$card_home/scdaemon.conf"
  GNUPGHOME=$card_home gpg --batch --card-status --with-colons 2>>"$LOG_FILE" \
    | awk -F: '$1 == "fpr" { print toupper($2 " " $3 " " $4) }' || true
  GNUPGHOME=$card_home gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf -- "$card_home"
}

util_format_fpr() { sed 's/..../& /g; s/ $//' <<<"$1"; }  # groups of 4 characters

# Signs SHA256SUMS of a backup with the current signing subkey: with the
# connected YubiKey when it holds that subkey (user PIN, then touch; the key
# is used from the card in a throwaway home holding only the public key),
# otherwise with the offline keyring (passphrase). Sets BACKUP_SIGNED_WITH.
backup_sign() {  # backup_sign BUNDLE_DIR
  local bundle_dir=$1 signing_fpr sign_home serial card_signed=0
  signing_fpr=$(gpg_subkey_fpr s)
  [[ -n $signing_fpr ]] || ui_die "No valid signing subkey: the backup cannot be signed"
  if [[ " $(yk_connected_card_fprs) " == *" $signing_fpr "* ]]; then
    serial=$(ykman list --serials 2>/dev/null | head -n1)
    sign_home=$(mktemp -d -p /dev/shm yubiforge-sign.XXXXXX)
    CLEANUP_DIRS+=("$sign_home")
    gpgconf_hardened_content >"$sign_home/gpg.conf"
    gpgconf_scdaemon_content >"$sign_home/scdaemon.conf"
    gpg --export "$KEY_FPR" | GNUPGHOME=$sign_home gpg --batch --import 2>>"$LOG_FILE"
    GNUPGHOME=$sign_home gpg --batch --card-status >>"$LOG_FILE" 2>&1 || true   # card stubs
    if [[ -n $OPT_PINS_FILE ]]; then
      secret_read_pins_file
      GNUPGHOME=$sign_home gpg --batch --pinentry-mode loopback --passphrase-fd 3 --detach-sign \
        --local-user "$signing_fpr!" --output "$bundle_dir/SHA256SUMS.sig" "$bundle_dir/SHA256SUMS" \
        3< <(printf '%s' "$SECRET_USER_PIN") 2>>"$LOG_FILE" && card_signed=1
    else
      ui_info "Signing the backup with YubiKey $serial: type its user PIN, then touch it if it blinks."
      GPG_TTY=$(tty 2>/dev/null || true) GNUPGHOME=$sign_home gpg --detach-sign --local-user "$signing_fpr!" \
        --output "$bundle_dir/SHA256SUMS.sig" "$bundle_dir/SHA256SUMS" 2>>"$LOG_FILE" && card_signed=1
    fi
    GNUPGHOME=$sign_home gpgconf --kill all >/dev/null 2>&1 || true
    rm -rf -- "$sign_home"
    if ((card_signed)); then
      BACKUP_SIGNED_WITH="YubiKey $serial"
    else
      rm -f -- "$bundle_dir/SHA256SUMS.sig"
      ui_warn "Signature with YubiKey $serial failed (see $LOG_FILE): signing with the offline keyring instead."
    fi
  fi
  if [[ ! -f $bundle_dir/SHA256SUMS.sig ]]; then
    ui_info "Signing the backup with the offline keyring (signing subkey ${signing_fpr: -16})."
    secret_ask_passphrase
    gpg_with_passphrase --detach-sign --local-user "$signing_fpr!" --output "$bundle_dir/SHA256SUMS.sig" \
      "$bundle_dir/SHA256SUMS" 2>>"$LOG_FILE" || return 1
    BACKUP_SIGNED_WITH="the offline keyring"
  fi
  gpg --batch --verify "$bundle_dir/SHA256SUMS.sig" "$bundle_dir/SHA256SUMS" >>"$LOG_FILE" 2>&1
}

# =============================================================================
# Encrypted backup archive. The backup folder is built in RAM, then packed
# (tar.gz) and encrypted with its own password: AES-256, iterated SHA-512 S2K
# (maximum count), integrity protected. Nothing in it (identity, YubiKey
# serial numbers, revocation certificates) is readable without the password.
# =============================================================================
readonly BACKUP_ARCHIVE_SUFFIX=".tar.gz.gpg"

backup_password_file() { printf '%s/backup-passphrase' "$OPT_WORKDIR"; }

secret_read_backup_passphrase_file() {
  [[ -f $OPT_BACKUP_PASSPHRASE_FILE ]] || ui_die "File not found: $OPT_BACKUP_PASSPHRASE_FILE"
  IFS= read -r SECRET_BACKUP_PASSPHRASE <"$OPT_BACKUP_PASSPHRASE_FILE" || true
  [[ -n $SECRET_BACKUP_PASSPHRASE ]] || ui_die "Empty backup password in $OPT_BACKUP_PASSPHRASE_FILE"
}

# Password for a new archive: --backup-passphrase-file, else the one already
# used in this session (kept in the RAM working directory, erased by 'wipe'),
# else a random one (recommended) or one typed by the user.
secret_backup_passphrase_for_backup() {
  local stored_file confirmation
  stored_file=$(backup_password_file)
  if [[ -n $OPT_BACKUP_PASSPHRASE_FILE ]]; then
    secret_read_backup_passphrase_file
  elif ((!OPT_NEW_BACKUP_PASSPHRASE)) && [[ -s $stored_file ]]; then
    IFS= read -r SECRET_BACKUP_PASSPHRASE <"$stored_file" || true
    ui_info "Same backup password as the previous backup of this session (--new-backup-passphrase for another one)"
  else
    { : </dev/tty; } 2>/dev/null || ui_die "No terminal to choose the backup password: use --backup-passphrase-file"
    if ui_confirm_default_yes "Generate a random backup password (150 bits, recommended)?"; then
      SECRET_BACKUP_PASSPHRASE=$(util_generate_passphrase)
      printf '\n  Backup password:  %s%s%s\n\n' "$COLOR_GREEN" "$SECRET_BACKUP_PASSPHRASE" "$COLOR_RESET" >/dev/tty
      printf '  Write it down NOW, apart from the backup: without it the backup cannot be opened.\n' >/dev/tty
      while :; do
        confirmation=$(ui_read_secret "  Type it again to confirm: ")
        [[ $confirmation == "$SECRET_BACKUP_PASSPHRASE" ]] && break
        ui_warn "Does not match, try again."
      done
      ui_clear_screen
    else
      ui_info "Choose it long and unpredictable (e.g. 6 or more random words)."
      while :; do
        SECRET_BACKUP_PASSPHRASE=$(ui_read_secret "Backup password (at least 20 characters): ")
        if ((${#SECRET_BACKUP_PASSPHRASE} < 20)); then ui_warn "Too short."; continue; fi
        confirmation=$(ui_read_secret "Confirm: ")
        [[ $confirmation == "$SECRET_BACKUP_PASSPHRASE" ]] && break
        ui_warn "Does not match."
      done
    fi
  fi
  printf '%s\n' "$SECRET_BACKUP_PASSPHRASE" >"$stored_file"
  chmod 600 "$stored_file"
}

# Password to open an archive: --backup-passphrase-file, else already known, else typed.
secret_backup_passphrase_for_opening() {
  if [[ -n $OPT_BACKUP_PASSPHRASE_FILE ]]; then secret_read_backup_passphrase_file
  elif [[ -z $SECRET_BACKUP_PASSPHRASE ]]; then SECRET_BACKUP_PASSPHRASE=$(ui_read_secret "Backup password: "); fi
}

# gpg with the backup password on file descriptor 3 (never on disk or in argv).
gpg_with_backup_passphrase() {
  gpg --batch --pinentry-mode loopback --passphrase-fd 3 "$@" 3< <(printf '%s' "$SECRET_BACKUP_PASSPHRASE")
}

# The secrets sheets of this session get the backup password.
secret_sheet_add_backup_password() {
  local sheet_file
  for sheet_file in "$OPT_WORKDIR"/secrets-*.txt; do
    grep -qF "Backup password: $SECRET_BACKUP_PASSPHRASE" "$sheet_file" && continue
    printf '\nBackup password: %s\n                 (opens the archives yubiforge-backup-*%s, from %s)\n' \
      "$SECRET_BACKUP_PASSPHRASE" "$BACKUP_ARCHIVE_SUFFIX" "$(util_utc_now)" >>"$sheet_file"
  done
}

# Sets BACKUP_DIR from --from: a backup folder, or an encrypted archive opened
# in RAM (under PARENT_DIRECTORY, removed at exit).
backup_open() {  # backup_open PATH PARENT_DIRECTORY
  local backup_path=$1 parent_directory=$2 opened_dir decrypt_home
  local -a top_dirs
  if [[ -d $backup_path ]]; then
    BACKUP_DIR=$(readlink -f "$backup_path")
    return 0
  fi
  [[ -f $backup_path ]] || ui_die "Backup not found: $backup_path"
  secret_backup_passphrase_for_opening
  opened_dir=$(mktemp -d -p "$parent_directory" opened-backup.XXXXXX)
  CLEANUP_DIRS+=("$opened_dir")
  decrypt_home="$opened_dir/.gnupg"
  install -m 700 -d "$decrypt_home"
  if ! GNUPGHOME=$decrypt_home gpg_with_backup_passphrase --decrypt "$backup_path" 2>>"$LOG_FILE" \
       | tar -xz -C "$opened_dir" --no-same-owner 2>>"$LOG_FILE"; then
    GNUPGHOME=$decrypt_home gpgconf --kill all >/dev/null 2>&1 || true
    ui_die "Cannot open $backup_path: wrong backup password, or not a YubiForge backup archive."
  fi
  GNUPGHOME=$decrypt_home gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf -- "$decrypt_home"
  mapfile -t top_dirs < <(find "$opened_dir" -mindepth 1 -maxdepth 1 -type d -name 'yubiforge-*')
  ((${#top_dirs[@]} == 1)) || ui_die "$backup_path does not hold exactly one YubiForge backup folder"
  BACKUP_DIR=${top_dirs[0]}
  ui_ok "Backup archive opened in RAM"
}

# Warns when the backup destination is not on an encrypted (dm-crypt) volume.
backup_check_destination() {  # backup_check_destination DIRECTORY
  local source_device
  if [[ $(util_fs_type "$1") == tmpfs ]]; then
    ui_warn "The destination is in RAM ($1): it will vanish on reboot."
    return 0
  fi
  source_device=$(findmnt -n -o SOURCE --target "$1" 2>/dev/null | head -n1)
  source_device=${source_device%%\[*}
  if [[ $source_device != /dev/* ]] || ! command -v lsblk >/dev/null; then
    ui_info "Could not check whether $1 is encrypted: it must be (LUKS)."
  elif lsblk -n -s -o TYPE "$source_device" 2>/dev/null | grep -qx crypt; then
    ui_ok "Destination on an encrypted volume ($source_device)"
  else
    ui_info "The destination ($source_device) is not on an encrypted volume: the archive itself is encrypted;"
    ui_info "an encrypted medium (LUKS) would add a second layer."
  fi
}

# Checks a backup folder before anything in it is used:
#   1. every file is listed in SHA256SUMS and matches it (nothing added or changed);
#   2. SHA256SUMS.sig is a good signature by a subkey of the key in params.conf;
#   3. that key is the right one: a connected YubiKey holds the signing subkey,
#      or the user compares the fingerprint with the secrets sheet.
# Unsigned backups (made by a pre-release version) are accepted after a warning.
# ALLOW_MISSING=1 accepts a partial copy (public files only: 'workstation').
backup_verify() {  # backup_verify DIRECTORY [ALLOW_MISSING]; KEY_FPR must be read first
  local source_dir=$1 allow_missing=${2:-0} unlisted verify_home status_output validsig_line
  local signing_subkey signature_timestamp signer_primary
  local -a check_options=(--quiet -c)
  [[ -f $source_dir/SHA256SUMS ]] || ui_die "$source_dir/SHA256SUMS missing: the backup cannot be checked"
  if ((allow_missing)); then check_options=(--quiet --ignore-missing -c); fi
  (cd "$source_dir" && sha256sum "${check_options[@]}" SHA256SUMS) \
    || ui_die "Invalid checksums in $source_dir: the backup was changed or damaged"
  unlisted=$(cd "$source_dir" && LC_ALL=C comm -23 \
    <(find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig -printf '%P\n' | LC_ALL=C sort) \
    <(sed -n 's/^[0-9a-f]\{64\}  \(\.\/\)\{0,1\}//p' SHA256SUMS | LC_ALL=C sort))
  [[ -z $unlisted ]] || ui_die "Files not covered by SHA256SUMS in $source_dir (added?): $(tr '\n' ' ' <<<"$unlisted")"
  ui_ok "Checksums OK"

  if [[ ! -f $source_dir/SHA256SUMS.sig ]]; then
    ui_warn "This backup is NOT signed (pre-release version): nothing proves it was not changed."
    ui_warn "Compare the key fingerprint with your secrets sheet: $(util_format_fpr "$KEY_FPR")"
    ui_confirm "Use it anyway?" || ui_die "Aborted: backup not trusted."
    return 0
  fi
  verify_home=$(mktemp -d -p /dev/shm yubiforge-verify.XXXXXX)
  CLEANUP_DIRS+=("$verify_home")
  gpgconf_hardened_content >"$verify_home/gpg.conf"
  GNUPGHOME=$verify_home gpg --batch --import "$source_dir/keys/public-key.asc" >>"$LOG_FILE" 2>&1 || true
  status_output=$(GNUPGHOME=$verify_home gpg --batch --status-fd 1 --verify "$source_dir/SHA256SUMS.sig" \
    "$source_dir/SHA256SUMS" 2>>"$LOG_FILE" || true)
  GNUPGHOME=$verify_home gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf -- "$verify_home"
  validsig_line=$(grep -m1 '^\[GNUPG:\] VALIDSIG ' <<<"$status_output" || true)
  [[ -n $validsig_line ]] || ui_die "INVALID signature on $source_dir/SHA256SUMS: the backup was changed, or does not come from this key."
  read -r _ _ signing_subkey _ signature_timestamp _ _ _ _ _ _ signer_primary <<<"$validsig_line"
  [[ $signer_primary == "$KEY_FPR" ]] || ui_die "The signature comes from key $signer_primary, not from the key of the backup ($KEY_FPR)."
  if grep -q '^\[GNUPG:\] REVKEYSIG ' <<<"$status_output"; then
    ui_warn "Signed by a subkey that has been revoked since: an older backup (before a 'rotate')?"
  elif grep -q '^\[GNUPG:\] EXPKEYSIG ' <<<"$status_output"; then
    ui_warn "Signed by a subkey that has expired since: an older backup?"
  fi
  ui_ok "Good signature, made on $(date -d "@$signature_timestamp" '+%F %T') by subkey ${signing_subkey: -16}"
  if [[ " $(yk_connected_card_fprs) " == *" $signing_subkey "* ]]; then
    ui_ok "The connected YubiKey holds that signing subkey: the backup comes from your key."
  else
    ui_info "Key fingerprint: $(util_format_fpr "$KEY_FPR")"
    ui_warn "Compare it with the fingerprint on your secrets sheet (no YubiKey holding the signing subkey is connected)."
    ui_confirm "Is it the same fingerprint?" || ui_die "Aborted: backup not trusted."
  fi
}

cmd_backup() {
  local bundle_dir file_path report_file staging_dir stamp archive_file readme_file member_count
  [[ -n $OPT_DEST ]] || ui_die "--dest DIRECTORY is required"
  workdir_init
  state_load
  [[ -d $OPT_DEST ]] || ui_die "Destination not found: $OPT_DEST"
  backup_check_destination "$OPT_DEST"
  stamp=$(date +%Y%m%d-%H%M%S)
  archive_file="$OPT_DEST/yubiforge-backup-$stamp$BACKUP_ARCHIVE_SUFFIX"
  readme_file="$OPT_DEST/yubiforge-backup-$stamp.README.txt"
  [[ ! -e $archive_file ]] || ui_die "Already exists: $archive_file"
  secret_backup_passphrase_for_backup
  # The folder is built in RAM; only the encrypted archive reaches the destination.
  staging_dir=$(mktemp -d -p "$TMPDIR" backup.XXXXXX)
  CLEANUP_DIRS+=("$staging_dir")
  bundle_dir="$staging_dir/yubiforge-${KEY_FPR: -16}-$stamp"
  mkdir -p "$bundle_dir"/{keys,config,tools}

  for file_path in "$EXPORT_DIR"/*.asc "$EXPORT_DIR/paperkey.txt" "$EXPORT_DIR/ownertrust.txt" "$EXPORT_DIR/ssh-public-key.pub"; do
    if [[ -f $file_path ]]; then cp "$file_path" "$bundle_dir/keys/"; fi
  done
  [[ -s $bundle_dir/keys/secret-keys.sym.asc ]] || ui_die "secret-keys.sym.asc missing from $EXPORT_DIR"
  for report_file in key-info.txt entropy-report.txt audit-report.txt choices-report.txt; do
    if [[ -f $EXPORT_DIR/$report_file ]]; then cp "$EXPORT_DIR/$report_file" "$bundle_dir/"; fi
  done
  if [[ -d $EXPORT_DIR/daily-config ]]; then cp -r "$EXPORT_DIR/daily-config" "$bundle_dir/"; fi
  cp "$GNUPG_HOME_DIR"/{gpg,gpg-agent,scdaemon}.conf "$bundle_dir/config/"
  cp "$STATE_FILE" "$bundle_dir/"
  if [[ -f $CARDS_LOG ]]; then cp "$CARDS_LOG" "$bundle_dir/"; else : >"$bundle_dir/cards.log"; fi
  cp "$SCRIPT_PATH" "$bundle_dir/tools/$SCRIPT_NAME"
  {
    echo "date: $(util_utc_now)"
    echo "script: YubiForge $VERSION"
    echo "system: $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"')"
    echo "kernel: $(uname -r)"
    gpg --version | head -n2
    if command -v ykman >/dev/null; then echo "ykman: $(ykman --version 2>/dev/null)"; fi
    dpkg-query -W -f='${Package} ${Version}\n' "${REQUIRED_PACKAGES[@]}" 2>/dev/null || true
  } >"$bundle_dir/tools/VERSIONS.txt"
  backup_write_readme "$bundle_dir/README.md"
  # shellcheck disable=SC2094  # SHA256SUMS is excluded from the list it is written to
  (cd "$bundle_dir" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
  if ! backup_sign "$bundle_dir"; then
    ui_die "The backup could not be signed (wrong passphrase?): nothing was written."
  fi
  member_count=$(find "$bundle_dir" -type f | wc -l)
  if ! tar -C "$staging_dir" -czf - "${bundle_dir##*/}" | gpg_with_backup_passphrase --symmetric \
       --cipher-algo AES256 --s2k-mode 3 --s2k-cipher-algo AES256 --s2k-digest-algo SHA512 \
       --s2k-count "$S2K_MAX_COUNT" --compress-algo none --output "$archive_file" 2>>"$LOG_FILE"; then
    rm -f -- "$archive_file"
    ui_die "Could not write the encrypted archive (see $LOG_FILE): nothing was written."
  fi
  # The archive must open with the password and hold every file.
  if [[ $(gpg_with_backup_passphrase --decrypt "$archive_file" 2>>"$LOG_FILE" | tar -tzf - 2>>"$LOG_FILE" | grep -cv '/$') != "$member_count" ]]; then
    rm -f -- "$archive_file"
    ui_die "The archive could not be read back (see $LOG_FILE): nothing was written."
  fi
  cat >"$readme_file" <<README_TEXT
YubiForge backup archive (encrypted) — created on $(util_utc_now) by YubiForge $VERSION

yubiforge-backup-$stamp$BACKUP_ARCHIVE_SUFFIX holds the backup folder of an OpenPGP
key: secret keys (also protected by the key passphrase), revocation certificates,
public key, YubiKeys, configuration, the script itself and a README with every
procedure. It is encrypted with the BACKUP PASSWORD (see your secrets sheet):
AES-256, iterated SHA-512 S2K.

Open it OFFLINE, in RAM:
  yubiforge.sh restore --from yubiforge-backup-$stamp$BACKUP_ARCHIVE_SUFFIX
or by hand:
  mkdir -m 700 /dev/shm/backup
  gpg --decrypt yubiforge-backup-$stamp$BACKUP_ARCHIVE_SUFFIX | tar -xz -C /dev/shm/backup
README_TEXT
  rm -rf -- "$staging_dir"
  chmod go-rwx "$archive_file" "$readme_file"
  sync
  touch "$OPT_WORKDIR/last-backup"
  secret_sheet_add_backup_password
  ui_ok "Backup created and signed with $BACKUP_SIGNED_WITH, encrypted with the backup password:"
  ui_ok "  $archive_file ($member_count files)"
  for file_path in "$OPT_WORKDIR"/secrets-*.txt; do
    ui_warn "Not in the backup (on purpose): $file_path. Store it apart from the backup."
  done
  ui_info "When the work is done and the backup is safe: '$SCRIPT_NAME wipe' erases the working directory."
}

# Imports the secret keys (the passphrase is checked right after, by an export).
restore_import_secret_keys() {  # restore_import_secret_keys OPENPGP_SECRET_KEYS_FILE
  gpg_with_passphrase --import "$1" 2>>"$LOG_FILE"
}

cmd_restore() {
  local source_dir secret_keys_file="" report_file unwrapped_file
  [[ -n $OPT_FROM ]] || ui_die "--from BACKUP is required (archive $BACKUP_ARCHIVE_SUFFIX or folder)"
  workdir_init
  backup_open "$OPT_FROM" "$TMPDIR"
  source_dir=$BACKUP_DIR
  if [[ -f $source_dir/keys/secret-keys.sym.asc ]]; then
    secret_keys_file="$source_dir/keys/secret-keys.sym.asc"
  elif [[ -f $source_dir/keys/secret-keys.asc ]]; then
    secret_keys_file="$source_dir/keys/secret-keys.asc"      # bundles from the first pre-release versions
  fi
  [[ -f $source_dir/params.conf && -n $secret_keys_file ]] || ui_die "$OPT_FROM is not a valid backup"

  guard_offline
  if workdir_has_key; then
    ((OPT_FORCE)) || ui_die "$OPT_WORKDIR already holds a key (--force to overwrite)"
    workdir_clear_key
  fi
  state_read "$source_dir/params.conf"
  backup_verify "$source_dir"
  # The GnuPG configuration is generated, never taken from the backup: options
  # such as pinentry-program would run a program that sees the passphrase.
  gpgconf_write_generation "$GNUPG_HOME_DIR"
  cp "$source_dir/params.conf" "$STATE_FILE"
  if [[ -f $source_dir/cards.log ]]; then cp "$source_dir/cards.log" "$CARDS_LOG"; fi
  cp "$source_dir"/keys/* "$EXPORT_DIR/"
  for report_file in key-info.txt entropy-report.txt audit-report.txt choices-report.txt; do
    if [[ -f $source_dir/$report_file ]]; then cp "$source_dir/$report_file" "$EXPORT_DIR/"; fi
  done
  if [[ -d $source_dir/daily-config ]]; then cp -r "$source_dir/daily-config" "$EXPORT_DIR/"; fi
  export_refresh_checksums

  secret_ask_passphrase
  if [[ $secret_keys_file == *.sym.asc ]]; then
    # Decrypt first, then import: two gpg processes running at once on a
    # keyring that does not exist yet race to create it ("invalid packet").
    # The file stays in RAM and still holds passphrase-protected keys.
    unwrapped_file=$(mktemp -p "$TMPDIR" unwrapped.XXXXXX)
    gpg_with_passphrase --yes --decrypt --output "$unwrapped_file" "$secret_keys_file" 2>>"$LOG_FILE" \
      || { rm -f -- "$unwrapped_file"; ui_die "Decryption failed (wrong passphrase?)"; }
    restore_import_secret_keys "$unwrapped_file" || { rm -f -- "$unwrapped_file"; ui_die "Import failed (see $LOG_FILE)"; }
    rm -f -- "$unwrapped_file"
  else
    restore_import_secret_keys "$secret_keys_file" || ui_die "Import failed (wrong passphrase?)"
  fi
  gpg --import-ownertrust <"$source_dir/keys/ownertrust.txt" 2>>"$LOG_FILE"
  gpg --with-colons --list-secret-keys "$KEY_FPR" 2>/dev/null | grep -q '^sec:' || ui_die "Key $KEY_FPR was not restored"
  secret_verify_passphrase
  touch "$OPT_WORKDIR/last-backup"   # identical to the backup just loaded
  # The next backups of this session reuse the password of the archive just opened.
  if [[ -f $OPT_FROM && -n $SECRET_BACKUP_PASSPHRASE ]]; then
    printf '%s\n' "$SECRET_BACKUP_PASSPHRASE" >"$(backup_password_file)"
    chmod 600 "$(backup_password_file)"
  fi
  ui_ok "Environment restored in $OPT_WORKDIR"
  gpg --list-secret-keys "$KEY_FPR" >&2
}

# Revokes the WHOLE key with the matching revocation certificate: no
# passphrase needed. Writes the revoked public key to publish.
cmd_revoke() {
  local source_dir="" certificate_file reason_code reason_tag revoke_home revoked_validity output_file reply
  workdir_init
  if [[ -n $OPT_FROM ]]; then
    backup_open "$OPT_FROM" "$TMPDIR"
    source_dir=$BACKUP_DIR
    [[ -f $source_dir/params.conf && -d $source_dir/keys ]] || ui_die "$OPT_FROM is not a valid backup"
    state_read "$source_dir/params.conf"
    backup_verify "$source_dir"
    source_dir="$source_dir/keys"
  else
    state_load
    source_dir=$EXPORT_DIR
  fi
  [[ -s $source_dir/public-key.asc ]] || ui_die "Public key missing in $source_dir"

  ui_title "Revocation of the WHOLE key $KEY_FPR ($KEY_NAME <$KEY_EMAIL>)"
  ui_warn "Once published, a revocation is permanent: nobody will be able to encrypt to this key"
  ui_warn "anymore and its signatures will be flagged. For a lost YubiKey, use 'rotate' instead."
  if [[ -z $OPT_REASON ]]; then
    ((OPT_YES)) && ui_die "--reason is required with -y (compromised | superseded | no-longer-used)"
    revocation_reason_menu 1
  fi
  reason_code=$(revocation_reason_code "$OPT_REASON") || ui_die "--reason: compromised | superseded | no-longer-used"
  reason_tag=$OPT_REASON
  certificate_file="$source_dir/revocation-$reason_code-$reason_tag.asc"
  [[ -s $certificate_file ]] || ui_die "Revocation certificate missing: $certificate_file"
  if ((!OPT_YES)); then
    reply=$(ui_prompt "To revoke the key, type 'REVOKE ${KEY_FPR: -16}': ") || reply=""
    [[ $reply == "REVOKE ${KEY_FPR: -16}" ]] || ui_die "Aborted: nothing was revoked."
  fi

  # Apply the certificate in a throwaway keyring holding only the public key.
  revoke_home=$(mktemp -d -p /dev/shm yubiforge-revoke.XXXXXX)
  CLEANUP_DIRS+=("$revoke_home")
  GNUPGHOME=$revoke_home gpg --batch --import "$source_dir/public-key.asc" 2>>"$LOG_FILE"
  sed 's/^:-----BEGIN PGP PUBLIC KEY BLOCK-----$/-----BEGIN PGP PUBLIC KEY BLOCK-----/' "$certificate_file" \
    | GNUPGHOME=$revoke_home gpg --batch --import 2>>"$LOG_FILE" || ui_die "Could not apply the revocation certificate"
  revoked_validity=$(GNUPGHOME=$revoke_home gpg --with-colons --list-keys "$KEY_FPR" 2>/dev/null | awk -F: '$1 == "pub" { print $2; exit }')
  [[ $revoked_validity == r ]] || ui_die "The key does not show as revoked after import (see $LOG_FILE)"
  output_file="${OPT_DEST:-$OPT_WORKDIR}/public-key-revoked-${KEY_FPR: -16}.asc"
  GNUPGHOME=$revoke_home gpg --armor --export "$KEY_FPR" >"$output_file"
  GNUPGHOME=$revoke_home gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf -- "$revoke_home"

  # The working keyring (if it holds this key) records the revocation too.
  if [[ -z $OPT_FROM ]]; then
    sed 's/^:-----BEGIN PGP PUBLIC KEY BLOCK-----$/-----BEGIN PGP PUBLIC KEY BLOCK-----/' "$certificate_file" \
      | gpg --batch --import 2>>"$LOG_FILE" || true
    gpg --armor --export "$KEY_FPR" >"$EXPORT_DIR/public-key.asc"
    export_refresh_checksums
  fi
  ui_ok "Key revoked ($(revocation_reason_text "$OPT_REASON")): $output_file"
  ui_info "Send it now to your contacts (they must import it) and wherever you shared the key"
  ui_info "(website, WKD, keyserver if you use one); import it on every workstation."
  ui_info "The YubiKeys can then be reset ('ykman openpgp reset') and reused."
}

# Lost or stolen YubiKey: revokes the current subkeys, creates new ones (same
# algorithm and validity), refreshes the exports. The identity, the primary
# key and the signatures received are kept; every YubiKey must be reprogrammed.
cmd_rotate() {
  local subkey_line subkey_index subkey_validity answer_spec reason_code remaining
  local sign_algorithm encrypt_algorithm
  local -a revoked_indexes=()
  workdir_init
  state_load
  guard_offline
  ui_title "Subkey rotation for key $KEY_FPR ($KEY_NAME <$KEY_EMAIL>)"
  ui_info "Use it when a YubiKey is lost or stolen: its subkeys are revoked and replaced."
  ui_info "Every remaining YubiKey must then be reprogrammed; the primary key does not change."
  if [[ -z $OPT_REASON ]]; then
    if ((OPT_YES)); then OPT_REASON=compromised; else revocation_reason_menu 1; fi
  fi
  reason_code=$(revocation_reason_code "$OPT_REASON") || ui_die "--reason: compromised | superseded | no-longer-used"
  secret_ask_passphrase
  secret_verify_passphrase
  ui_confirm "Revoke the current subkeys ($(revocation_reason_text "$OPT_REASON")) and create new ones?" \
    || ui_die "Aborted: nothing was changed."

  # Every subkey that is not revoked yet (expired ones included).
  while read -r subkey_line; do
    read -r subkey_index _ subkey_validity _ <<<"$subkey_line"
    [[ $subkey_validity == r ]] && continue
    revoked_indexes+=("$subkey_index")
  done < <(gpg_subkey_table)
  ((${#revoked_indexes[@]})) || ui_die "No subkey to revoke"

  ui_title "Revocation of the current subkeys"
  answer_spec=""
  for subkey_index in "${revoked_indexes[@]}"; do
    answer_spec+=$(gpg_answer keyedit.prompt "key $subkey_index")$'\n'
  done
  answer_spec+=$(
    gpg_answer keyedit.prompt revkey
    gpg_answer keyedit.revoke.subkey.okay y
    gpg_answer ask_revocation_reason.code "$reason_code"
    gpg_answer ask_revocation_reason.text "$(revocation_reason_text "$OPT_REASON") (subkey rotation)"
    gpg_answer ask_revocation_reason.text ""
    gpg_answer ask_revocation_reason.okay y
    gpg_answer keyedit.prompt save
  )
  gpg_drive "$answer_spec" "$SECRET_PASSPHRASE" --edit-key "$KEY_FPR" || ui_die "Subkey revocation failed (see $LOG_FILE)"
  remaining=$(gpg_subkey_table | awk '$3 != "r"' | wc -l)
  ((remaining == 0)) || ui_die "Some subkeys are not revoked (see $LOG_FILE)"
  ui_ok "${#revoked_indexes[@]} subkey(s) revoked ($(revocation_reason_text "$OPT_REASON"))"

  ui_title "New subkeys"
  sign_algorithm=rsa4096 encrypt_algorithm=rsa4096
  gpg_with_passphrase --quick-add-key "$KEY_FPR" "$sign_algorithm" sign "$KEY_SUBKEY_EXPIRE" 2>>"$LOG_FILE"
  ui_ok "Sign subkey ($sign_algorithm)"
  gpg_with_passphrase --quick-add-key "$KEY_FPR" "$encrypt_algorithm" encr "$KEY_SUBKEY_EXPIRE" 2>>"$LOG_FILE"
  ui_ok "Encrypt subkey ($encrypt_algorithm)"
  gpg_with_passphrase --quick-add-key "$KEY_FPR" "$sign_algorithm" auth "$KEY_SUBKEY_EXPIRE" 2>>"$LOG_FILE"
  ui_ok "Authenticate subkey ($sign_algorithm)"

  state_write
  keygen_export_material
  gpgconf --kill gpg-agent
  audit_key || ui_warn "The audit reports issues: see above."
  export_refresh_checksums
  ui_title "Next steps"
  ui_info "1. '$SCRIPT_NAME backup --dest <encrypted media>' (the old backup still has the old subkeys)."
  ui_info "2. '$SCRIPT_NAME yubikey': reprogram EVERY remaining YubiKey and a replacement for the lost one."
  ui_info "3. Publish $EXPORT_DIR/public-key.asc and import it on every workstation: the old subkeys"
  ui_info "   then show as revoked. Messages encrypted to the old subkeys can only be read with"
  ui_info "   the old secret (offline backups made before the rotation)."
}

# Erases the working directory (secret keys, exports, logs) and YubiForge's
# temporary directories from RAM. Refuses when something changed since the
# last backup (generate, yubikey, renew, rotate...), unless --force.
cmd_wipe() {
  local last_backup newest_change leftover
  if [[ ! -d $OPT_WORKDIR ]]; then
    ui_info "Nothing to wipe: $OPT_WORKDIR does not exist."
    return 0
  fi
  # Only a directory created by YubiForge is ever removed.
  [[ -d $OPT_WORKDIR/gnupghome && -d $OPT_WORKDIR/export && $OPT_WORKDIR != / ]] \
    || ui_die "$OPT_WORKDIR is not a YubiForge working directory: nothing removed."
  if [[ -f $STATE_FILE ]]; then
    last_backup=$(stat -c %Y "$OPT_WORKDIR/last-backup" 2>/dev/null || echo 0)
    newest_change=$(find "$EXPORT_DIR" "$STATE_FILE" -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -n1 | cut -d. -f1 || true)
    if [[ -f $CARDS_LOG ]] && (($(stat -c %Y "$CARDS_LOG") > ${newest_change:-0})); then
      newest_change=$(stat -c %Y "$CARDS_LOG")
    fi
    if ((last_backup < ${newest_change:-0})); then
      ui_warn "Something changed since the last backup (generate, yubikey, renew, rotate...)."
      ((OPT_FORCE)) || ui_die "Run '$SCRIPT_NAME backup --dest <encrypted media>' first (or --force to lose it)."
    fi
  fi
  for leftover in "$OPT_WORKDIR"/secrets-*.txt; do
    ui_warn "Will be erased: $leftover (make sure it is printed or stored apart from the backup)"
  done
  if [[ -s $(backup_password_file) ]]; then
    ui_warn "Will be erased: the backup password of this session (make sure it is written down)"
  fi
  ui_confirm "Erase $OPT_WORKDIR (secret keys, exports, logs) from this machine?" || ui_die "Aborted: nothing erased."
  gpgconf --homedir "$GNUPG_HOME_DIR" --kill all >/dev/null 2>&1 || true
  for leftover in "$OPT_WORKDIR"/card.* /dev/shm/yubiforge-inspect.* /dev/shm/yubiforge-rng.* /dev/shm/yubiforge-revoke.*; do
    [[ -d $leftover ]] && gpgconf --homedir "$leftover" --kill all >/dev/null 2>&1
  done
  # Overwrite before removal (best effort: tmpfs pages are reused in place).
  find "$OPT_WORKDIR" /dev/shm/yubiforge-inspect.* /dev/shm/yubiforge-rng.* /dev/shm/yubiforge-revoke.* \
    -type f -exec shred --zero --remove {} + 2>/dev/null || true
  rm -rf -- "${OPT_WORKDIR:?}" /dev/shm/yubiforge-inspect.* /dev/shm/yubiforge-rng.* /dev/shm/yubiforge-revoke.*
  ui_ok "Working directory erased: $OPT_WORKDIR"
}

# =============================================================================
# Daily workstation (connected machine; public key only, the subkeys stay on
# the YubiKey, the primary key never comes here)
# =============================================================================
workstation_pinentry_package() {
  case ${XDG_CURRENT_DESKTOP:-} in
    *KDE*|*LXQt*) printf 'pinentry-qt\n' ;;
    "")
      if [[ -n ${WAYLAND_DISPLAY:-}${DISPLAY:-} ]]; then printf 'pinentry-gnome3\n'; else printf 'pinentry-curses\n'; fi ;;
    *) printf 'pinentry-gnome3\n' ;;
  esac
}

# GPGME library name: libgpgme11t64 (Debian 13), libgpgme45 (Ubuntu 26.04).
workstation_gpgme_package() {
  local candidate
  for candidate in libgpgme11t64 libgpgme45 libgpgme11; do
    if apt-cache show "$candidate" >/dev/null 2>&1; then printf '%s\n' "$candidate"; return 0; fi
  done
}

workstation_thunderbird_steps() {
  cat >&2 <<STEPS

  Thunderbird (Debian package or Ubuntu Snap; a Flatpak may not reach GnuPG):
   1. Settings > General > Config Editor...: set mail.openpgp.allow_external_gnupg
      to true, then restart Thunderbird.
   2. Account Settings > End-To-End Encryption > Add Key... > "Use your external
      key through GnuPG (e.g. from a smartcard)", key ID: 0x${KEY_FPR: -16}
   3. Tools > OpenPGP Key Manager > File > Import Public Key(s) From File:
      the public key (keys/public-key.asc), so Thunderbird can encrypt to you.
   4. The account address must be one of the key's identities: $KEY_EMAIL${KEY_ALIASES[*]:+ ${KEY_ALIASES[*]}}
   5. Test: a signed message to yourself (PIN, then touch the YubiKey when it
      blinks: Thunderbird shows nothing while it waits), then an encrypted one.
STEPS
}

cmd_workstation() {
  local source_dir gnupg_dir saved_dir="" conf_file sudo_prefix="" pinentry_package gpgme_package shell_rc marker
  local card_ok=0 attempt test_file import_home other_keys generated_dir open_parent
  local -a packages
  [[ -n $OPT_FROM ]] || ui_die "--from BACKUP is required (archive $BACKUP_ARCHIVE_SUFFIX, folder, or a copy of its public files)"
  if ((EUID == 0)) && ((!OPT_FORCE)); then
    ui_die "Run it as the user who will use the YubiKey, not as root (sudo is used for the packages)."
  fi
  # An archive is opened in RAM; only its public files are used, then it is removed.
  open_parent=$(mktemp -d -p /dev/shm yubiforge-ws.XXXXXX)
  CLEANUP_DIRS+=("$open_parent")
  backup_open "$OPT_FROM" "$open_parent"
  source_dir=$BACKUP_DIR
  [[ -f $source_dir/params.conf && -f $source_dir/keys/public-key.asc ]] \
    || ui_die "$source_dir: params.conf or keys/public-key.asc missing"
  state_read "$source_dir/params.conf"
  ui_info "Key: $KEY_FPR ($KEY_NAME <$KEY_EMAIL>)"
  backup_verify "$source_dir" 1
  ui_info "Only public data is used: the secret key never comes to this machine."

  # The user's own GnuPG home, not YubiForge's working directory.
  gnupg_dir=${ORIGINAL_GNUPGHOME:-$HOME/.gnupg}
  export GNUPGHOME=$gnupg_dir
  install -m 700 -d "$gnupg_dir"
  LOG_FILE="$gnupg_dir/yubiforge-workstation.log"
  : >"$LOG_FILE"

  if ((OPT_NO_INSTALL)); then
    ui_info "Package installation skipped (--no-install)"
  else
    ui_title "Packages"
    pinentry_package=$(workstation_pinentry_package)
    packages=("${WORKSTATION_PACKAGES[@]}" "$pinentry_package")
    if ((OPT_GIT)); then packages+=(git); fi
    if ((EUID != 0)); then sudo_prefix="sudo"; fi
    $sudo_prefix apt-get update
    gpgme_package=$(workstation_gpgme_package)
    if [[ -n $gpgme_package ]]; then packages+=("$gpgme_package"); else ui_warn "No GPGME package found (needed by mail clients)"; fi
    ui_info "Installing: ${packages[*]}"
    $sudo_prefix env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
    if $sudo_prefix systemctl enable --now pcscd.socket >/dev/null 2>&1; then ui_ok "pcscd.socket enabled"
    else ui_warn "Could not enable pcscd.socket"; fi
  fi

  ui_title "GnuPG configuration ($gnupg_dir)"
  # Generated here, never copied from the backup (a changed file could run a
  # program that sees the PIN). The PIN mode comes from --daily-pin, else from
  # the backup's daily-config (pcsc-shared: every use), else from the profile.
  if [[ -z $OPT_DAILY_PIN ]]; then
    if [[ -f $source_dir/daily-config/scdaemon.conf ]]; then
      if grep -qx 'pcsc-shared' "$source_dir/daily-config/scdaemon.conf"; then OPT_DAILY_PIN=operation; else OPT_DAILY_PIN=session; fi
    else
      read -r _ _ OPT_DAILY_PIN < <(protection_settings "${KEY_PROTECTION:-maximum}" || echo "- - operation")
    fi
  fi
  generated_dir=$(mktemp -d -p /dev/shm yubiforge-daily.XXXXXX)
  CLEANUP_DIRS+=("$generated_dir")
  gpgconf_write_daily "$generated_dir"
  for conf_file in gpg.conf gpg-agent.conf scdaemon.conf; do
    if [[ -f $source_dir/daily-config/$conf_file ]] \
      && ! cmp -s <(grep -v '^#' "$source_dir/daily-config/$conf_file") <(grep -v '^#' "$generated_dir/$conf_file"); then
      ui_warn "daily-config/$conf_file of the backup differs from the expected settings: not used."
    fi
  done
  ui_info "Workstation PIN: $([[ $OPT_DAILY_PIN == operation ]] && echo 'every use' || echo 'once per session') (--daily-pin to change)"
  for conf_file in gpg.conf gpg-agent.conf scdaemon.conf; do
    if [[ -f $gnupg_dir/$conf_file ]] && ! cmp -s "$gnupg_dir/$conf_file" "$generated_dir/$conf_file"; then
      if [[ -z $saved_dir ]]; then
        saved_dir="$gnupg_dir/yubiforge-saved-$(date +%Y%m%d-%H%M%S)"
        install -m 700 -d "$saved_dir"
      fi
      cp -p "$gnupg_dir/$conf_file" "$saved_dir/"
    fi
    install -m 600 "$generated_dir/$conf_file" "$gnupg_dir/$conf_file"
  done
  rm -rf -- "$generated_dir"
  if [[ -n $saved_dir ]]; then ui_info "Previous configuration saved in $saved_dir"; fi
  ui_ok "gpg.conf, gpg-agent.conf, scdaemon.conf installed"
  gpgconf --kill all >/dev/null 2>&1 || true

  # Only the expected key is imported, and only it gets ultimate trust: a
  # changed public-key.asc or ownertrust.txt cannot slip another key in.
  import_home=$(mktemp -d -p /dev/shm yubiforge-import.XXXXXX)
  CLEANUP_DIRS+=("$import_home")
  GNUPGHOME=$import_home gpg --batch --import "$source_dir/keys/public-key.asc" >>"$LOG_FILE" 2>&1 || true
  GNUPGHOME=$import_home gpg --batch --export "$KEY_FPR" >"$import_home/key.gpg" 2>>"$LOG_FILE" || true
  other_keys=$(GNUPGHOME=$import_home gpg --with-colons --list-keys 2>/dev/null | awk -F: -v own="$KEY_FPR" \
    '$1 == "pub" { in_pub = 1; next } $1 == "fpr" && in_pub { if ($10 != own) count++; in_pub = 0 } END { print count + 0 }')
  GNUPGHOME=$import_home gpgconf --kill all >/dev/null 2>&1 || true
  [[ -s $import_home/key.gpg ]] || ui_die "keys/public-key.asc does not hold key $KEY_FPR"
  if ((other_keys)); then ui_warn "keys/public-key.asc also holds $other_keys other key(s): ignored."; fi
  gpg --batch --import "$import_home/key.gpg" >>"$LOG_FILE" 2>&1 || ui_die "Public key import failed (see $LOG_FILE)"
  rm -rf -- "$import_home"
  printf '%s:6:\n' "$KEY_FPR" | gpg --batch --import-ownertrust >>"$LOG_FILE" 2>&1 \
    || ui_warn "Could not set the trust (see $LOG_FILE)"
  ui_ok "Public key imported, trusted as your own key"
  if gpg --with-colons --list-secret-keys "$KEY_FPR" 2>/dev/null | awk -F: '$1 == "sec" && $15 !~ /^[0-9A-Fa-f]/ && $15 != "#" { found = 1 } END { exit !found }'; then
    ui_warn "This GnuPG home holds the PRIMARY secret key: it should stay offline."
  fi

  ui_title "YubiKey"
  # A few tries: pcscd may need a moment after scdaemon restarted.
  for attempt in 1 2 3; do
    ui_log "card-status attempt $attempt"
    if gpg --card-status >>"$LOG_FILE" 2>&1 \
      && gpg --with-colons --list-secret-keys "$KEY_FPR" 2>/dev/null | awk -F: '$1 == "ssb" && $15 ~ /^D2760001240/ { found = 1 } END { exit !found }'; then
      card_ok=1
      break
    fi
    sleep 2
  done
  if ((card_ok)); then
    ui_ok "YubiKey linked: the subkeys are used from the card (they never leave it)"
  else
    ui_warn "No YubiKey holding this key was found. Plug one in, then run 'gpg --card-status'."
    ui_warn "If it is plugged in, another program may hold it (another gpg-agent, ykman): close it, or 'gpgconf --kill scdaemon' there."
  fi

  ui_title "SSH"
  case ${SHELL:-} in
    */zsh) shell_rc="$HOME/.zshrc" ;;
    *)     shell_rc="$HOME/.bashrc" ;;
  esac
  marker="# YubiForge: SSH through the YubiKey (gpg-agent)"
  if grep -qF "$marker" "$shell_rc" 2>/dev/null; then
    ui_ok "Already enabled in $shell_rc"
  else
    {
      printf '\n%s\n' "$marker"
      # shellcheck disable=SC2016  # written literally into the shell startup file
      printf '%s\n' 'export GPG_TTY=$(tty)' \
        'export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)' \
        'gpgconf --launch gpg-agent'
    } >>"$shell_rc"
    ui_ok "Enabled in $shell_rc (open a new terminal)"
  fi
  if [[ -f $source_dir/keys/ssh-public-key.pub ]]; then
    ui_info "SSH public key, for ~/.ssh/authorized_keys on your servers:"
    cat "$source_dir/keys/ssh-public-key.pub" >&2
  fi

  ui_title "git"
  if ((OPT_GIT)) && ! command -v git >/dev/null; then
    ui_warn "git is not installed: signing not configured (install git, then run this command again)."
  elif ((OPT_GIT)); then
    git config --global user.signingkey "$KEY_FPR"
    git config --global gpg.format openpgp
    git config --global commit.gpgsign true
    git config --global tag.gpgSign true
    ui_ok "git signs commits and tags with $KEY_FPR (set user.email to one of the key's addresses)"
  else
    ui_info "Not configured: '--git' makes git sign commits and tags with this key."
  fi

  ui_title "Thunderbird"
  workstation_thunderbird_steps

  ui_title "Check"
  if printf 'YubiForge workstation test\n' | gpg --batch --trust-model always --encrypt --recipient "$KEY_FPR" \
      --output /dev/null 2>>"$LOG_FILE"; then
    ui_ok "Encryption to the key works (public key only, no YubiKey needed)"
  else
    ui_warn "Encryption to the key failed (see $LOG_FILE)"
  fi
  if ((card_ok)) && ((!OPT_YES)) && [[ -t 0 ]] \
    && ui_confirm "Test signature and decryption now (PIN, then touch the YubiKey when it blinks)?"; then
    GPG_TTY=$(tty)
    export GPG_TTY
    gpg-connect-agent updatestartuptty /bye >/dev/null 2>&1 || true
    if printf 'YubiForge signature test\n' | gpg --clearsign --local-user "$KEY_FPR" 2>>"$LOG_FILE" | gpg --verify >>"$LOG_FILE" 2>&1; then
      ui_ok "Signature made with the YubiKey and verified"
    else
      ui_warn "Signature test failed (see $LOG_FILE)"
    fi
    test_file=$(mktemp)
    printf 'YubiForge decryption test\n' | gpg --batch --trust-model always --encrypt --recipient "$KEY_FPR" --output "$test_file" --yes 2>>"$LOG_FILE"
    if [[ $(gpg --decrypt "$test_file" 2>>"$LOG_FILE") == "YubiForge decryption test" ]]; then
      ui_ok "Message decrypted with the YubiKey"
    else
      ui_warn "Decryption test failed (see $LOG_FILE)"
    fi
    rm -f -- "$test_file"
  fi
  ui_ok "Workstation ready. Log: $LOG_FILE"
}

cmd_status() {
  ui_info "Working directory: $OPT_WORKDIR"
  if util_is_online; then ui_info "Network: online"; else ui_info "Network: offline"; fi
  if [[ -f $STATE_FILE ]]; then
    state_read "$STATE_FILE"
    gpg --list-secret-keys "$KEY_FPR" >&2 2>/dev/null || ui_warn "Keyring unreadable"
    if [[ -s $CARDS_LOG ]]; then
      ui_info "Provisioned YubiKeys:"
      cat "$CARDS_LOG" >&2
    fi
  else
    ui_info "No key in progress."
  fi
  if command -v ykman >/dev/null; then
    ui_info "Connected YubiKeys:"
    ykman list >&2 2>/dev/null || true
  fi
}

# Security guide: what every choice changes (defaults are the most secure).
cmd_guide() {
  cat <<GUIDE
YubiForge $VERSION — security choices and their impact
==================================================
Every default is the most secure choice. This guide explains what each
option changes, so that a setting is only relaxed knowingly.

1. Where to run what
   'setup' runs on a connected machine (packages). Everything else runs
   OFFLINE (no default route): generate, yubikey, restore, renew. Secrets
   stay in RAM ($OPT_WORKDIR); an active swap is refused (sudo swapoff -a;
   --allow-swap to accept it); core dumps are disabled. Offline means no
   default route and no network interface up with an address. When the
   machine is online, these commands offer to disconnect it with
   NetworkManager ('nmcli networking off' + 'nmcli radio all off'): the
   state is kept after a reboot; 'nmcli networking on && nmcli radio all
   on' reconnects.
   Before 'generate': check the clock (date -u; the key's creation date
   comes from it, a date in the future makes the key unusable elsewhere) and
   restrict ptrace (sudo sysctl kernel.yama.ptrace_scope=1; Debian allows
   every process of your user to read the others' memory by default).
   'wipe' erases that directory once the backup is safe (it otherwise stays
   until the next reboot, or until logout: on Debian and Ubuntu, systemd
   erases the user's /dev/shm files when the last session ends, so stay
   logged in until 'backup' is done). --allow-online removes the offline protection:
   the key would be created on a machine reachable from outside.

2. Number of YubiKeys (generate --yubikeys N; default: asked, 2 with -y)
   Plan at least 2: one for daily use, one stored in a safe place. All of
   them receive the SAME subkeys, so either one works everywhere. With a
   single YubiKey, losing it means restoring the offline backup on an offline
   machine before you can sign or decrypt again.

3. Algorithm: RSA 4096
   In NSA CNSA 1.0 (RSA >= 3072), which the NSA advisory of December 2026
   ("Immediate Actions to Push Toward Post-Quantum") keeps as the interim
   choice for systems that cannot do post-quantum yet, such as YubiKeys.
   Works on every YubiKey 4/5 and with all OpenPGP / SSH software; slower on
   the YubiKey (~1 s per signature), larger keys and signatures. Not affected
   by EUCLEAK: that side channel (YubiKey firmware < 5.7) targets ECDSA only.
   Elliptic-curve keys are not offered: the advisory lists most curves among
   the algorithms to replace, and the ones it keeps (P-384, P-521) use ECDSA
   (EUCLEAK on firmware < 5.7, a random value for every signature).
   Preferences (default "cnsa"): AES-256 and SHA-512/384 only, as in CNSA.
   --no-cnsa also accepts AES-192/128 and SHA-256 as fallbacks for very old
   correspondents' software.
   Post-quantum: RSA does not resist a quantum computer. CNSA 2.0
   asks for ML-KEM-1024 and ML-DSA-87, which no YubiKey supports yet. When
   YubiKeys and OpenPGP do, generate a NEW key with them, publish it with a
   transition statement signed by both keys, then revoke this one. Short
   subkey validity (2 years) keeps that migration close.

4. Protection level (--protection; default: maximum)
   - maximum: PIN + touch for every signature, decryption and SSH use. The
     touch requirement is locked on the YubiKey: malware that learns the
     admin PIN cannot disable it; changing it means reprogramming the
     YubiKey from the backup.
   - high: same, but the touch requirement can be relaxed later with the
     admin PIN.
   - standard: PIN once per session and a touch valid 15 s: comfortable for
     frequent SSH/git, but a malicious process can use the YubiKey without
     you during those windows.
   Fine tuning (one setting each): --touch, --signature-pin, --daily-pin.

5. PINs (yubikey)
   - Each PIN is chosen separately: random by default (Enter), or typed
     ("n"), e.g. a memorable user PIN and a random admin PIN.
   - Random user PIN: 8 digits, the recommended compromise. With 3 tries,
     8 random digits leave 3 chances in 100 million, as good as letters, and
     digits are easy to type everywhere (keypad, phone over NFC).
   - Random admin PIN and reset code: 150 bits (XXXXX-XXXXX-..., like the key
     passphrase). They are rarely typed, and would still resist brute force if
     an attack on the YubiKey ever bypassed the 3-try counter or extracted the
     stored PIN hash. In that same case the user PIN is the weak link: a long
     typed one (letters, 12+ characters) raises it too. Answering "n" lets you type your own PINs, any
     characters (--pins-file also works). After 3 wrong user PINs the PIN is
     blocked (the admin PIN unblocks it); after 3 wrong admin PINs only a
     reset of OpenPGP helps.
   - 'yubikey' writes a secrets sheet (passphrase and PINs) in the working
     directory, in RAM: print it or store it on a SECOND encrypted medium,
     never next to the backup ('backup' does not copy it, 'wipe' erases it).
     --no-secrets-sheet: no sheet.
   - Cardholder data (name, login, language, URL) is NOT written by default:
     anyone can read it without the PIN, and a lost YubiKey would tell who
     owns it. It plays no part in signing, decryption or SSH. --card-holder
     writes the name and the login (e-mail); --lang and --url their fields.
   - KDF (on): PINs are hashed before reaching the YubiKey. --no-kdf only
     for very old tools.
   - --reset-code adds a third secret able to unblock the user PIN: handy,
     but one more secret to protect (off by default).
   - --pin-retries raises the number of tries: more comfort, more guesses.

6. Validity (generate asks a number of years: primary key 2 to 20, default
   5; subkeys 1 to 10, default 2)
   An expiration date is a safety net: if every backup and revocation
   certificate is lost, the key stops being valid by itself. The primary key
   stays offline and can live longer (it can be revoked at any time with the
   revocation certificates); the subkeys travel on the YubiKeys, and
   a shorter period limits the damage of a lost YubiKey. 'renew' extends each
   one for its own period (offline, from the backup); the YubiKeys need no
   change. Subkeys outliving the primary key stop working with it. --expire /
   --primary-expire set other durations (e.g. 18m); 'never' removes the
   safety net.

7. Entropy (always: keyboard + mouse, plus the YubiKey RNG when connected)
   The Linux generator (ChaCha20, kernel >= 5.18) is strong once initialized;
   'generate' refuses to run when it is not. Independent sources are mixed in
   as defense in depth: 4096 bits from the YubiKey hardware RNG, random typing
   and mouse movements. Keyboard and mouse are mandatory, so that the key
   never depends on a single extra generator: if a flaw were found later in
   the YubiKey RNG, the other sources would still protect the key. A mouse
   must be connected (reading it may need sudo).

8. Passphrase (generate)
   Default: a random 150-bit passphrase, written on paper. It protects the
   offline backup (AES-256, SHA-512 S2K) and the paper key. Your own
   passphrase is accepted (>= 20 characters): as strong if it is long and
   unpredictable (e.g. 6 or more random words), much weaker if it is a phrase
   or a variation of a known password. It alone protects keys/paperkey.txt.

9. Backup and revocation
   'backup' writes everything needed to rebuild: keep it on encrypted media,
   in at least two places, and the passphrase separately. Print
   keys/paperkey.txt (printing writes a copy to the print spool,
   /var/spool/cups, and often to the printer memory: empty them, or copy by
   hand): it rebuilds the secret key from paper with the public
   key (procedure in the backup README; each line has a checksum). Four revocation
   certificates (compromised / superseded / no longer used / no reason) can
   revoke the key even without the passphrase: protect them as well.
   A backup is ONE archive encrypted with its own password (random by
   default, written on the secrets sheet; AES-256, iterated SHA-512 S2K):
   nothing in it (identity, YubiKey serial numbers, revocation
   certificates) is readable without it. Keep the password apart from the
   backup: without it the backup cannot be opened.
   Every backup is signed by the signing subkey (with the YubiKey when it
   holds that subkey, else with the passphrase); 'restore', 'revoke' and
   'workstation' refuse a changed backup and check that the signer is your
   key (connected YubiKey, or the fingerprint on your secrets sheet).

10. Lost or stolen YubiKey: 'rotate'
   Its subkeys stay protected by the PIN (3 tries) and the touch, but a copy
   is now in other hands. 'rotate' (offline, from the backup) revokes the
   subkeys and creates new ones; the primary key, the identity and the
   signatures received are kept. Then back up, reprogram every YubiKey and
   publish the public key. With a single YubiKey this is also the moment to
   buy a second one.

11. Compromised primary key or retired identity: 'revoke'
   'revoke' applies the revocation certificate of the chosen reason (no
   passphrase needed) and writes the revoked public key to publish. It is
   permanent: nobody can encrypt to the key anymore.

12. Daily workstation: 'workstation --from <backup>'
   Runs on the connected daily machine, as your user. It installs GnuPG, a
   pinentry and GPGME (Thunderbird), copies the daily configuration, imports
   the PUBLIC key only (the subkeys stay on the YubiKey, the primary key
   stays offline; no other key from the backup is imported, and the GnuPG
   configuration is generated, not copied), enables SSH through gpg-agent, optionally git signing
   (--git), and explains the Thunderbird settings. The secret files of the
   backup are not read: copying only the public files to that machine is
   enough (see the backup README).

13. E-mail addresses: 'alias'
   'alias --add ADDRESS' adds an identity, 'alias --remove ADDRESS' revokes
   one (offline, from the backup, with the passphrase). Every address of the
   key is visible to whoever has the public key, and they link your
   identities together: use separate keys for addresses that must not be
   linked. A revoked address cannot be erased from copies already given:
   it shows as revoked once the updated public key is imported. Then back
   up and send the new public key; the YubiKeys need no change.
GUIDE
}

# =============================================================================
# Command line
# =============================================================================
cli_usage() {
  cat <<USAGE
YubiForge $VERSION — OpenPGP keys + YubiKey (Debian 13, Ubuntu 26.04) — by FabDotNET

Usage: $SCRIPT_NAME <command> [options]
Read '$SCRIPT_NAME guide' first: it explains every choice and its security impact.
All defaults are the most secure choices.

Commands:
  guide                 Security guide: what each choice changes
  setup      [ONLINE]   Install packages, enable pcscd, entropy diagnostics
  entropy               Entropy diagnostics (status) and collection (YubiKey RNG, keyboard, mouse)
  cards                 Connected YubiKeys: firmware, capabilities, keys already present
  generate   [OFFLINE]  Generate the primary key (Certify) and the S/E/A subkeys
  audit                 Check the key against best practices
  yubikey    [OFFLINE]  Reset and program one or more YubiKeys
  backup                Create a complete backup folder (future rebuild)
  restore    [OFFLINE]  Load a backup into the working directory
  renew      [OFFLINE]  Extend the expiration (primary key and subkeys), refresh exports
  alias      [OFFLINE]  Add (--add) or revoke (--remove) e-mail addresses of the key
  rotate     [OFFLINE]  Lost or stolen YubiKey: revoke the subkeys and create new ones
  revoke                Revoke the WHOLE key with a revocation certificate (no passphrase)
  wipe                  Erase the working directory from RAM (refused without a recent backup)
  status                Show the current state
  workstation [ONLINE]  Daily machine: packages, GnuPG config, public key, SSH, git, Thunderbird

Common options:
  --workdir DIR          Working directory (default: $OPT_WORKDIR, in RAM)
  --passphrase-file F    Read the passphrase from F (otherwise: typed or generated)
  --allow-online         generate / yubikey / restore: do not require being offline
  --allow-swap           Same steps: accept an active swap (secrets could reach the disk)
  --no-banner            Do not print the banner
  -y, --yes              Do not ask questions (secrets are still typed, entropy still collected)

setup:
  --no-install           Checks only, no apt
  --no-rngtest           Skip the rngtest statistical test

entropy / generate (keyboard AND mouse are always collected, plus the YubiKey RNG
when a YubiKey is connected):
  --entropy-bits N       Keyboard / mouse entropy per source (default: $OPT_ENTROPY_BITS estimated bits)

generate:
  --name "First Last"    Name (required)
  --email ADDRESS        Primary address (required)
  --alias ADDRESS        Additional address (repeatable, or comma-separated list)
  (algorithm: RSA 4096, NSA CNSA 1.0, works on every YubiKey 4/5 and all software)
  --no-cnsa              Preferences: also AES-192/128 and SHA-256 (default: AES-256, SHA-512/384)
  --expire DURATION      Subkey validity (default: asked, 1 to 10 years; $KEY_SUBKEY_EXPIRE with -y)
  --primary-expire DUR.  Primary key validity (default: asked, 2 to 20 years; $KEY_PRIMARY_EXPIRE with -y)
  --yubikeys N           Number of YubiKeys planned (default: asked, 2 with -y; at least 2 advised)
  --force                Overwrite an existing key in the working directory

generate / yubikey:
  --protection PROFILE   maximum | high | standard (default: menu; maximum with -y).
                         Chosen at generate, stored and reused by yubikey:
                           maximum  PIN + touch for every use, touch locked on the YubiKey
                           high     PIN + touch for every use, touch can be relaxed later
                           standard PIN once per session, one touch valid 15 s
  --daily-pin MODE       Override: operation (PIN for every signature / decryption /
                         SSH on the workstation) | session (once per session)

yubikey:
  --count N              Number of YubiKeys to program (default: number planned at generate)
  --pins-file F          File with USER_PIN=…, ADMIN_PIN=…, RESET_CODE=… (missing ones are asked:
                         random by default, or typed)
  --reset-code           Also set a reset code
  --pin-retries "P R A"  Retries for PIN / reset code / admin PIN
  --touch POLICY         Override: fixed | on | cached | cached-fixed | off
                           fixed: touch for every operation, cannot be relaxed without
                           an OpenPGP reset; cached: one touch valid 15 s
  --no-kdf               Disable the PIN KDF (enabled by default)
  --signature-pin POLICY Override: always | once: PIN for every signature, stored on
                         the YubiKey
  --disable-otp          Disable the USB OTP interface (no accidental 'cccc…')
  --wipe                 -y mode: allow erasing a YubiKey that holds other keys
                         (without -y: the content is shown and 'ERASE <serial>' is required)
  --force                -y mode: reprogram a YubiKey that already holds this key
  --card-holder          Write the cardholder name and login (e-mail) on the card
                         (default: nothing: anyone can read them without the PIN)
  --lang CODE            Cardholder language on the card (default: none)
  --url URL              Public key URL on the card (default: none)
  --no-secrets-sheet     Do not write the secrets sheet (passphrase + PINs, in RAM;
                         never copied by backup, erased by wipe)

backup:   --dest DIR     Where the backup is written: ONE encrypted archive
                         yubiforge-backup-<date>.tar.gz.gpg (+ a README), signed inside with the
                         YubiKey (PIN + touch) or the passphrase
          --backup-passphrase-file F  Backup password (default: random, shown once, or typed;
                         reused by the next backups of the session)
          --new-backup-passphrase     Do not reuse the backup password of this session
restore:  --from BACKUP  Backup archive (.tar.gz.gpg) or folder to load; --force to overwrite
          --backup-passphrase-file F  Backup password (asked otherwise)
rotate:   --reason R     compromised (default) | superseded | no-longer-used
revoke:   --reason R     compromised | superseded | no-longer-used (asked otherwise)
          --from DIR     Use a backup folder instead of the working directory
          --dest DIR     Where to write the revoked public key (default: working directory)
alias:    --add ADDRESS  Add an e-mail address (repeatable, or a comma-separated list)
          --remove ADDR. Revoke an alias (it stays visible as revoked; not the primary address)
wipe:     --force        Erase even if something changed since the last backup
workstation: --from B   Backup archive or folder (opened in RAM, only its public files are read)
          --git          Sign git commits and tags with the key
          --daily-pin M  operation | session (default: as chosen at generate)
          --no-install   No apt (configuration only)
renew:    --expire DUR.  New subkey validity from today; --primary-expire DUR. for the
                         primary key (default: the validities chosen at generate)

Typical workflow:
  $SCRIPT_NAME setup                                   # online machine
  # --- disconnect the network (cable AND Wi-Fi), sudo swapoff -a, plug in a YubiKey ---
  $SCRIPT_NAME guide
  $SCRIPT_NAME cards
  $SCRIPT_NAME generate --name "Alice Martin" --email alice@example.com \\
      --alias alice@personal.example --alias a.martin@work.example
  $SCRIPT_NAME backup --dest /media/encrypted-usb
  $SCRIPT_NAME yubikey                                 # planned YubiKeys, stored protection
  $SCRIPT_NAME backup --dest /media/encrypted-usb
  $SCRIPT_NAME wipe
  # --- on the daily machine (connected) ---
  $SCRIPT_NAME workstation --from /media/encrypted-usb/yubiforge-<id>-<date>
USAGE
}

cli_parse() {
  local -a alias_list
  local alias_address
  while (($#)); do
    case $1 in
      --workdir|--name|--email|--alias|--aliases|--add|--remove|--expire|--primary-expire|--passphrase-file|\
      --pins-file|--count|--touch|--pin-retries|--url|--lang|--dest|--from|--entropy-bits|--backup-passphrase-file|\
      --signature-pin|--daily-pin|--protection|--yubikeys|--reason)
        (($# >= 2)) || ui_die "Option $1 requires a value" ;;
    esac
    case $1 in
      --workdir)          OPT_WORKDIR=$2; shift ;;
      --name)             KEY_NAME=$2; shift ;;
      --email)            KEY_EMAIL=$2; shift ;;
      --alias|--aliases)
        IFS=',' read -r -a alias_list <<<"$2"
        for alias_address in "${alias_list[@]}"; do
          alias_address=${alias_address// /}
          if [[ -n $alias_address ]]; then KEY_ALIASES+=("$alias_address"); fi
        done
        shift ;;
      --expire)           KEY_SUBKEY_EXPIRE=$2; OPT_SUBKEY_EXPIRE_GIVEN=1; shift ;;
      --primary-expire)   KEY_PRIMARY_EXPIRE=$2; OPT_PRIMARY_EXPIRE_GIVEN=1; shift ;;
      --passphrase-file)  OPT_PASSPHRASE_FILE=$2; shift ;;
      --pins-file)        OPT_PINS_FILE=$2; shift ;;
      --count)            OPT_COUNT=$2; shift ;;
      --yubikeys)         OPT_YUBIKEYS=$2; shift ;;
      --touch)            OPT_TOUCH_POLICY=$2; shift ;;
      --no-kdf)           OPT_KDF=0 ;;
      --reset-code)       OPT_SET_RESET_CODE=1 ;;
      --pin-retries)      OPT_PIN_RETRIES=$2; shift ;;
      --disable-otp)      OPT_DISABLE_OTP=1 ;;
      --signature-pin)    OPT_SIGNATURE_PIN=$2; shift ;;
      --protection)       OPT_PROTECTION=$2; shift ;;
      --daily-pin)        OPT_DAILY_PIN=$2; shift ;;
      --url)              OPT_CARD_URL=$2; shift ;;
      --lang)             OPT_CARD_LANG=$2; shift ;;
      --card-holder)      OPT_CARD_HOLDER=1 ;;
      --no-secrets-sheet) OPT_SECRETS_SHEET=0 ;;
      --git)              OPT_GIT=1 ;;
      --dest)             OPT_DEST=$2; shift ;;
      --backup-passphrase-file) OPT_BACKUP_PASSPHRASE_FILE=$2; shift ;;
      --new-backup-passphrase)  OPT_NEW_BACKUP_PASSPHRASE=1 ;;
      --from)             OPT_FROM=$2; shift ;;
      --reason)           OPT_REASON=$2; shift ;;
      --entropy-bits)     OPT_ENTROPY_BITS=$2; shift ;;
      --allow-online)     OPT_ALLOW_ONLINE=1 ;;
      --allow-swap)       OPT_ALLOW_SWAP=1 ;;
      --no-cnsa)          KEY_PREFERENCES=broad ;;
      --add|--remove)
        IFS=',' read -r -a alias_list <<<"$2"
        for alias_address in "${alias_list[@]}"; do
          alias_address=${alias_address// /}
          [[ -n $alias_address ]] || continue
          if [[ $1 == --add ]]; then OPT_ALIAS_ADD+=("$alias_address"); else OPT_ALIAS_REMOVE+=("$alias_address"); fi
        done
        shift ;;
      --wipe)             OPT_WIPE=1 ;;
      --no-install)       OPT_NO_INSTALL=1 ;;
      --no-rngtest)       OPT_RNGTEST=0 ;;
      --no-banner)        OPT_BANNER=0 ;;
      --force)            OPT_FORCE=1 ;;
      -y|--yes)           OPT_YES=1 ;;
      -h|--help)          cli_usage; exit 0 ;;
      *)                  ui_die "Unknown option: $1 (see --help)" ;;
    esac
    shift
  done
  if [[ ! $OPT_ENTROPY_BITS =~ ^[1-9][0-9]*$ ]] || ((OPT_ENTROPY_BITS > 8192)); then
    ui_die "--entropy-bits: 1 to 8192"
  fi
  [[ -z $OPT_YUBIKEYS || $OPT_YUBIKEYS =~ ^[1-9][0-9]?$ ]] || ui_die "--yubikeys: 1 to 99"
  [[ -z $OPT_REASON || $OPT_REASON =~ ^(compromised|superseded|no-longer-used)$ ]] \
    || ui_die "--reason: compromised | superseded | no-longer-used"
  [[ -z $OPT_PROTECTION || $OPT_PROTECTION =~ ^(maximum|high|standard)$ ]] || ui_die "--protection: maximum | high | standard"
  [[ -z $OPT_TOUCH_POLICY || $OPT_TOUCH_POLICY =~ ^(off|on|fixed|cached|cached-fixed)$ ]] \
    || ui_die "--touch: off | on | fixed | cached | cached-fixed"
  [[ -z $OPT_SIGNATURE_PIN || $OPT_SIGNATURE_PIN =~ ^(once|always)$ ]] || ui_die "--signature-pin: once | always"
  [[ -z $OPT_DAILY_PIN || $OPT_DAILY_PIN =~ ^(operation|session)$ ]] || ui_die "--daily-pin: operation | session"
}

main() {
  local argument
  if (($# == 0)); then ui_banner; cli_usage; exit 1; fi
  CURRENT_COMMAND=$1
  shift
  for argument in "$@"; do
    if [[ $argument == --no-banner ]]; then OPT_BANNER=0; fi
  done
  case $CURRENT_COMMAND in
    --version)      echo "$VERSION"; exit 0 ;;
    -h|--help|help) ui_banner; cli_usage; exit 0 ;;
    guide)          ui_banner; cmd_guide; exit 0 ;;
  esac
  ui_banner
  cli_parse "$@"
  ORIGINAL_GNUPGHOME=${GNUPGHOME:-}
  workdir_set_paths
  case $CURRENT_COMMAND in
    setup)    cmd_setup ;;
    entropy)  cmd_entropy ;;
    cards)    cmd_cards ;;
    generate) util_require_commands gpg gpgconf; cmd_generate ;;
    audit)    util_require_commands gpg; cmd_audit ;;
    yubikey)  util_require_commands gpg gpgconf; cmd_yubikey ;;
    backup)   util_require_commands gpg; cmd_backup ;;
    restore)  util_require_commands gpg gpgconf; cmd_restore ;;
    renew)    util_require_commands gpg gpgconf; cmd_renew ;;
    alias)    util_require_commands gpg gpgconf; cmd_alias ;;
    rotate)   util_require_commands gpg gpgconf; cmd_rotate ;;
    revoke)   util_require_commands gpg; cmd_revoke ;;
    wipe)     cmd_wipe ;;
    status)   cmd_status ;;
    workstation) cmd_workstation ;;
    *)        ui_die "Unknown command: $CURRENT_COMMAND (see --help)" ;;
  esac
}

# Run only when executed: sourcing the file just loads the functions (tests).
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
