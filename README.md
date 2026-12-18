# YubiForge

OpenPGP key forge with a hardened configuration and an automatic audit, and
provisioning of one or more YubiKeys, for Debian 13 and Ubuntu 26.04 LTS.

**Version 1.0.2** (2026-12-05) · Bash · by FabDotNET

Model: a **Certify-only** primary key kept offline, and 3 subkeys
**Sign / Encrypt / Authenticate** copied identically to every YubiKey. All work
happens in RAM (`/dev/shm/yubiforge`). Every default is the most secure choice;
`./yubiforge.sh guide` explains the impact of each choice before you make it.

## Features

- **RSA 4096 with CNSA 1.0 preferences** (AES-256, SHA-512/384), works on every
  YubiKey 4/5 and with all OpenPGP software.
- **Several YubiKeys with the same subkeys**: plan them at `generate` (at least
  2 advised), program them now or later from the backup.
- **Offline by design**: key steps refuse an online machine or an active swap,
  and offer to disconnect with NetworkManager.
- **Mandatory entropy collection**: keyboard and mouse, plus the YubiKey
  hardware RNG when one is connected.
- **Protection profiles** `maximum` / `high` / `standard`: PIN and touch policy
  for every signature, decryption and SSH use.
- **Random secrets**: 150-bit key passphrase, admin PIN, reset code and backup
  password; 8-digit user PIN; read from `/dev/random`. Each one can be typed
  instead.
- **Secrets never in a command line**: PINs reach the YubiKey through the
  yubikit Python API on a file descriptor; nothing secret in the environment or
  in core dumps.
- **One encrypted, signed backup archive** that rebuilds everything later, plus
  a paper backup (`paperkey`).
- **Full life cycle**: new YubiKey, renewal, lost or stolen YubiKey (`rotate`),
  added or retired e-mail addresses (`alias`), whole-key revocation (`revoke`).
- **Daily workstation setup** (`workstation`): public key only, SSH through
  gpg-agent, git signing, Thunderbird.
- **GOOD / FAIR / WEAK summary** of every choice before anything is generated,
  and an `audit` command for the resulting key.

## Requirements

- Debian 13 or Ubuntu 26.04 LTS (a Debian 13 live session works), with `sudo`.
- One or more YubiKeys 4 or 5 with the OpenPGP application. Only the OpenPGP
  application is used; the other applications (FIDO, OTP, PIV, OATH) are left
  untouched (`--disable-otp` only switches off the USB OTP keyboard interface,
  and only when you ask).
- A network connection for `setup` only (package installation). The key steps
  then run offline.
- An encrypted medium (LUKS USB stick) for the backup is strongly advised.

`setup` installs what is needed: `gnupg`, `gpg-agent`, `scdaemon`, `pcscd`,
`libccid`, `yubikey-manager`, `sq` and a few tools; it enables `pcscd` and adds a
polkit rule so the local user can reach the YubiKey.

## Installation

Download the repository (or a release archive), check it, then run the script
from a local folder:

```sh
git clone <repository-url> yubiforge
cd yubiforge
chmod +x yubiforge.sh
./yubiforge.sh --help
```

No installation step is needed: `yubiforge.sh` is a single Bash script.

## Quick start

```sh
./yubiforge.sh setup                         # CONNECTED machine: packages, pcscd, polkit, diagnostics
# --- disconnect the network: nmcli networking off && nmcli radio all off
#     (kept after a reboot; 'generate' offers it), or cable AND Wi-Fi; sudo swapoff -a,
#     plug in a YubiKey (its hardware RNG adds entropy) ---
./yubiforge.sh guide                         # what each choice changes
./yubiforge.sh cards                         # firmware / capabilities / existing keys
./yubiforge.sh generate --name "Alice Martin" --email alice@example.com \
    --alias alice@personal.example --alias a.martin@work.example
./yubiforge.sh backup  --dest /media/usb     # ONE encrypted archive; backup password random (shown once)
./yubiforge.sh yubikey                       # the YubiKeys planned at generate, stored protection
./yubiforge.sh backup  --dest /media/usb     # records the YubiKeys, signed with one (PIN + touch)
# store the secrets sheet (copied by hand, or on a SECOND encrypted medium kept elsewhere)
./yubiforge.sh wipe                          # erase the working directory from RAM
# --- on the daily machine (connected), as your own user ---
./yubiforge.sh workstation --from /media/usb/yubiforge-backup-<date>.tar.gz.gpg --git
```

`yubikey` writes a **secrets sheet** (`secrets-<id>-<date>.txt`: passphrase,
PINs, serial numbers) in the working directory, in RAM. `backup` never copies
it (the backup holds the secret key protected by that passphrase); `wipe`
erases it. **Stay logged in until the backup is done**: on Debian and Ubuntu,
systemd erases the user's files in `/dev/shm` a few seconds after logout.

`workstation` prepares the daily machine: GnuPG, a pinentry, GPGME (mail
clients), the daily configuration, the **public** key only (the subkeys stay on
the YubiKey), SSH through gpg-agent, optional git signing (`--git`), and the
Thunderbird steps (external GnuPG key).

> **Warning**: with `--from <archive>`, the complete backup (encrypted secret
> key, revocation certificates) is brought to a connected machine and the
> backup password is typed there. To avoid this, copy only the public files of
> the backup to that machine (`SHA256SUMS`, `SHA256SUMS.sig`, `params.conf`,
> `keys/public-key.asc`, `keys/ssh-public-key.pub`,
> `daily-config/scdaemon.conf` and `tools/yubiforge.sh`, keeping the folder
> layout) and pass that folder to `--from`: the files are still checked against
> the signed `SHA256SUMS`. See the README inside the backup.

## Commands

| Command | Where | Purpose |
|---|---|---|
| `guide` | any | Security guide: what each choice changes |
| `setup` | online | Install packages, enable pcscd, entropy diagnostics, clock and ptrace checks |
| `entropy` | any | Entropy diagnostics and collection (YubiKey RNG, keyboard, mouse) |
| `cards` | any | Connected YubiKeys: firmware, capabilities, keys already present |
| `generate` | offline | Primary key (Certify) and the S/E/A subkeys |
| `audit` | any | Check the key against best practices |
| `yubikey` | offline | Reset and program one or more YubiKeys |
| `backup` | any | One encrypted, signed backup archive |
| `restore` | offline | Load a backup into the working directory |
| `renew` | offline | Extend the expiration of the primary key and subkeys |
| `alias` | offline | Add (`--add`) or revoke (`--remove`) e-mail addresses |
| `rotate` | offline | Lost or stolen YubiKey: revoke the subkeys and create new ones |
| `revoke` | any | Revoke the whole key with a revocation certificate (no passphrase) |
| `wipe` | any | Erase the working directory from RAM (refused without a recent backup) |
| `status` | any | Show the current state |
| `workstation` | online | Daily machine: packages, GnuPG config, public key, SSH, git, Thunderbird |

See `./yubiforge.sh --help` for every option.

## Security model

- **Algorithms**: following the NSA advisory "Immediate Actions to Push Toward
  Post-Quantum" (December 2026), the algorithm is **RSA 4096** with AES-256 and
  SHA-512/384 only, i.e. **CNSA 1.0**, the interim suite for systems that cannot
  do post-quantum cryptography yet: no YubiKey supports ML-KEM / ML-DSA. RSA
  4096 is the only algorithm: it works on every YubiKey 4/5 and is not affected
  by EUCLEAK (ECDSA only). It does not resist a quantum computer: when
  post-quantum YubiKeys and OpenPGP exist, generate a new key and revoke this
  one (`guide`, section 3).
- **Offline**: `generate`, `yubikey`, `restore`, `renew` and `rotate` check
  that the machine has no default route and no network interface up with an
  address. With NetworkManager they offer to disconnect (`nmcli networking off`
  + `nmcli radio all off`, kept after a reboot), then check that the machine is
  really offline. If it is still online, they ask for an explicit confirmation
  (not recommended), and refuse in `-y` mode; `--allow-online` overrides. They
  also refuse an active swap (RAM pages, the working directory included, could
  be written to disk; zram is accepted; `--allow-swap` to override).
- **Clock and process isolation**: the summary shows the UTC clock (it becomes
  the key creation date; rated WEAK if earlier than the release date) and rates
  Yama `ptrace_scope` (0 = FAIR: another process of the same user could read
  the script's memory). `setup` reports both.
- **Secrets** stay in RAM (`/dev/shm`, no core dumps), never in a command line
  or the environment (PINs reach the YubiKey through the yubikit API on a file
  descriptor), and are cleared from the screen and the terminal scrollback once
  written down. Random secrets are read from `/dev/random`, which waits for the
  kernel random generator to be initialized.
- **Backups**: a backup is **one encrypted archive**
  `yubiforge-backup-<date>.tar.gz.gpg` (tar.gz, then AES-256 with iterated
  SHA-512 S2K, integrity protected) with its own **backup password**: random
  (150 bits, shown once and retyped) or chosen, reused by the next backups of
  the same session, written on the secrets sheet. Nothing in it (identity,
  YubiKey serial numbers, revocation certificates) is readable without it, and
  the file name says nothing about the key. Inside, the secret keys are also
  encrypted with the key passphrase, and every file is listed in `SHA256SUMS`,
  **signed** by the key's signing subkey (with the YubiKey when it holds that
  subkey: PIN, then touch; otherwise with the passphrase). An encrypted medium
  (LUKS) adds a second layer. A `.README.txt` next to the archive explains how
  to open it.
- **Using a backup**: `restore`, `revoke` and `workstation` refuse a changed or
  added file and a bad signature, and check that the signer is your key (a
  connected YubiKey holding the signing subkey, or the fingerprint on your
  secrets sheet). They never take GnuPG configuration files from a backup (they
  generate them), and `workstation` imports only your key and trusts only it.
  The backup README gives the commands to check a backup by hand, without
  trusting any script.

`generate` creates an RSA 4096 key, asks how many YubiKeys will hold the key (at
least 2 advised), the protection level and the validity, collects entropy
(keyboard and mouse, mandatory, plus the YubiKey hardware RNG), then shows a
GOOD / FAIR / WEAK summary of every choice and generates nothing without
confirmation.

## Life cycle

- **New YubiKey**: `restore --from <backup>`, then `yubikey`, then `backup`.
- **Key close to expiry**: `restore --from <backup>`, then `renew`, then
  `backup`, and publish the new public key (YubiKeys need no change).
- **Lost or stolen YubiKey**: `restore --from <backup>`, then `rotate` (revokes
  the subkeys, creates new ones), then `backup`, `yubikey` (reprogram every
  YubiKey) and publish the new public key.
- **New or obsolete e-mail address**: `restore --from <backup>`, then
  `alias --add …` or `alias --remove …` (revoked, still visible), then `backup`
  and send the new public key (YubiKeys need no change).
- **Compromised primary key or retired identity**:
  `revoke --from <backup> --reason …` (no passphrase needed), then publish the
  revoked public key.
- Backups are opened in RAM with the backup password (`--from` takes the
  archive).
- **Every backup lost**: the printed `paperkey.txt` and the public key rebuild
  the secret key (procedure in the backup README).

## Defaults

| Choice | Default | Range / alternatives |
|---|---|---|
| Algorithm | RSA 4096 (NSA CNSA 1.0) | — |
| Preferences | CNSA: AES-256, SHA-512/384 only | `--no-cnsa` (also AES-192/128, SHA-256) |
| YubiKeys | asked, 2 suggested | `--yubikeys N` |
| Validity | primary key 5 years, subkeys 2 years | asked: 2–20 / 1–10 years; `--primary-expire`, `--expire` |
| Protection | `maximum` | `--protection maximum \| high \| standard` |
| Entropy | keyboard + mouse (mandatory) + YubiKey RNG (4096 bits) | `--entropy-bits N` |
| Cardholder data on the YubiKey | none (name, login, language and URL are readable without the PIN) | `--card-holder`, `--lang`, `--url` |
| PINs | random 8-digit user PIN, random 150-bit admin PIN, each chosen separately; KDF on, 3 tries, no reset code; secrets sheet in RAM | "n" to type one (any characters), `--pins-file` (missing ones asked), `--reset-code` (random 150 bits by default), `--pin-retries`, `--no-kdf`, `--no-secrets-sheet` |

| `--protection` | Touch (`--touch`) | Card signature PIN (`--signature-pin`) | Workstation PIN (`--daily-pin`) |
|---|---|---|---|
| `maximum` (default) | `fixed`: every use, locked (only an OpenPGP reset removes it) | `always` | `operation`: every signature, decryption and SSH use |
| `high` | `on`: every use, can be relaxed later | `always` | `operation` |
| `standard` | `cached`: one touch valid 15 s | `once` | `session`: once per session |

The individual options override one setting of the profile, e.g.
`yubikey --touch cached` with the `maximum` profile. Changing a `fixed` touch
policy later means reprogramming the YubiKey from the backup (`restore`, then
`yubikey --force`). Encryption and signature verification only use the public
key (no PIN, no YubiKey).

Digits are the recommended compromise for the user PIN: the YubiKey blocks it
after 3 wrong tries, so 8 random digits (3 chances in 100 million) are as safe
as letters, and digits are easy to type everywhere (keypad, phone over NFC). A
random PIN that happens to be trivial (e.g. `12345678`) is drawn again, and a
trivial typed PIN is refused. The admin PIN and the reset code are rarely
typed, so their random values have 150 bits (`XXXXX-XXXXX-…`, like the key
passphrase): they would resist brute force even if the YubiKey try counter were
bypassed.

## Known limitations

- **Not post-quantum**: RSA 4096 does not resist a quantum computer (see the
  security model).
- Supported systems: Debian 13 and Ubuntu 26.04 LTS only (`apt`, `pcscd`,
  polkit and systemd behaviour are system-specific).

## License

MIT License. Copyright (c) 2026 FabDotNET. See [LICENSE](LICENSE).
