# YubiForge

OpenPGP key forge (hardened configuration, automatic audit) and provisioning of
one or more YubiKeys, for Debian 13 and Ubuntu 26.04 LTS — by FabDotNET.

Model: **Certify-only** primary key kept offline, 3 subkeys **Sign / Encrypt / Authenticate**
copied identically to every YubiKey. All work happens in RAM (`/dev/shm/yubiforge`).
Every default is the most secure choice; `./yubiforge.sh guide` explains the
impact of each choice.

```sh
./yubiforge.sh setup                         # CONNECTED machine: packages, pcscd, polkit, diagnostics
# --- disconnect the network (cable AND Wi-Fi), sudo swapoff -a,
#     plug in ALL YubiKeys (at least the oldest one) ---
./yubiforge.sh guide                         # what each choice changes
./yubiforge.sh cards                         # firmware / supported algorithms / existing keys
./yubiforge.sh generate --name "Alice Martin" --email alice@example.com \
    --alias alice@personal.example --alias a.martin@work.example
./yubiforge.sh backup  --dest /media/encrypted-usb
./yubiforge.sh yubikey                       # the YubiKeys planned at generate, stored protection
./yubiforge.sh backup  --dest /media/encrypted-usb  # records the YubiKeys, signed with one (PIN + touch)
# store the secrets sheet (copied by hand, or on a SECOND encrypted medium kept elsewhere)
./yubiforge.sh wipe                          # erase the working directory from RAM
# --- on the daily machine (connected), as your own user ---
./yubiforge.sh workstation --from /media/encrypted-usb/yubiforge-<id>-<date> --git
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

## Security model

- **Offline**: `generate`, `yubikey`, `restore`, `renew` and `rotate` refuse to
  run when the machine has a default route or a network interface up with an
  address (`--allow-online` to override), and when a swap is active (RAM pages,
  the working directory included, could be written to disk; zram is accepted;
  `--allow-swap` to override).
- **Secrets** stay in RAM (`/dev/shm`, no core dumps), never in a command line
  or the environment (PINs reach the YubiKey through the yubikit API on a file
  descriptor), and are cleared from the screen and the terminal scrollback once
  written down.
- **Backups**: the secret keys are encrypted with the passphrase (AES-256,
  iterated SHA-512 S2K, integrity protected); the whole folder is listed in
  `SHA256SUMS`, **signed** by the key's signing subkey, with the YubiKey when it
  holds that subkey (PIN, then touch), otherwise with the passphrase. The
  revocation certificates and public files are not encrypted: keep the backup
  on encrypted media (LUKS); `backup` warns otherwise.
- **Using a backup**: `restore`, `revoke` and `workstation` refuse a changed or
  added file and a bad signature, and check that the signer is your key (a
  connected YubiKey holding the signing subkey, or the fingerprint on your
  secrets sheet). They never take GnuPG configuration files from a backup (they
  generate them), and `workstation` imports only your key and trusts only it.
  The backup README gives the commands to check a backup by hand, without
  trusting any script.

`generate` asks how many YubiKeys will hold the key (at least 2 advised), asks
to plug in the oldest one (it decides the algorithm), the protection level and
the validity, collects entropy (keyboard and mouse, mandatory, plus the YubiKey
hardware RNG), then shows a GOOD / FAIR / WEAK summary of every choice and
generates nothing without confirmation.

Later:

- new YubiKey: `restore --from <backup>`, then `yubikey`, then `backup`;
- key close to expiry: `restore --from <backup>`, then `renew`, then `backup`
  and publish the new public key (YubiKeys need no change);
- lost or stolen YubiKey: `restore --from <backup>`, then `rotate` (revokes the
  subkeys, creates new ones), then `backup`, `yubikey` (reprogram every YubiKey)
  and publish the new public key;
- compromised primary key or retired identity: `revoke --from <backup> --reason …`
  (no passphrase needed), then publish the revoked public key;
- every backup lost: the printed `paperkey.txt` and the public key rebuild the
  secret key (procedure in the backup README).

## Defaults

| Choice | Default | Range / alternatives |
|---|---|---|
| Algorithm | decided by the oldest YubiKey: `ed25519` (firmware >= 5.2.3), else `rsa4096` | `--algo ed25519 \| rsa4096` |
| YubiKeys | asked, 2 suggested | `--yubikeys N` |
| Validity | primary key 5 years, subkeys 2 years | asked: 2–20 / 1–10 years; `--primary-expire`, `--expire` |
| Protection | `maximum` | `--protection maximum \| high \| standard` |
| Entropy | keyboard + mouse (mandatory) + YubiKey RNG (4096 bits) | — |
| PINs | random 8-digit PIN, 12-digit admin PIN, KDF, 3 tries, no reset code; secrets sheet in RAM | typed (any characters), `--pins-file`, `--reset-code`, `--pin-retries`, `--no-kdf`, `--no-secrets-sheet` |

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

Digits are the recommended compromise for the PINs: the YubiKey blocks the PIN
after 3 wrong tries, so 8 random digits (3 chances in 100 million) are as safe
as letters, and digits are easy to type everywhere (keypad, phone over NFC).
Answering "n" to the random PIN question lets you type your own, any
characters.

## Ubuntu 26.04: GnuPG import issue

GnuPG 2.4.8 on Ubuntu 26.04 (libgcrypt 1.12) often fails to convert
**imported** cv25519 secret subkeys: "Bad passphrase" with the right
passphrase. Generating, programming YubiKeys and daily use are not affected,
and backups made on Ubuntu are sound (Debian 13 imports them without error).
`restore` works around it: it converts every key right after the import and
redoes the import in an emptied key store when needed (25/25 restores
succeeded, one needed a second import). `tests/cv25519-import-test.sh` shows
whether a machine is affected; Debian 13 (GnuPG 2.4.7) is not.

See `./yubiforge.sh --help`, `./yubiforge.sh guide` and the `README.md`
generated in each backup.
