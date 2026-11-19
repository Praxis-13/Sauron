<div align="center">

```
 ____                    ____      _     _
| __ )  ___  __ _ _   _ / ___|___ | | __| |
|  _ \ / _ \/ _` | | | | |   / _ \| |/ _` |
| |_) |  __/ (_| | |_| | |__| (_) | | (_| |
|____/ \___|\__,_|\__,_|\____\___/|_|\__,_|
```

# BeauCold

**B.E.A.U. — Cold**
*Background Environment Audit Utility (Cold-State Edition)*

Know when someone is watching your screen. Keep your private folders encrypted.
No admin rights required.

🐧 **Linux only** · Made by the BeauCold community, for the community, made with ❤️

[![Build](https://github.com/SolarianDuck/NoTrustDefender/actions/workflows/publish.yml/badge.svg)](https://github.com/SolarianDuck/NoTrustDefender/actions/workflows/publish.yml)
[![Release](https://img.shields.io/github/v/release/SolarianDuck/NoTrustDefender?include_prereleases&label=release)](https://github.com/SolarianDuck/NoTrustDefender/releases)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-informational)
![Rust](https://img.shields.io/badge/rust-1.75%2B-orange)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

## ❓ Why does this software exist?

Because **you deserve to know when you're being watched.**

On a lot of machines (school labs, shared workstations, company laptops) you are not the administrator. Someone else installed the software, someone else holds the keys, and someone else can quietly open a VNC, SSH, or RDP session and look at your screen without you ever noticing.

BeauCold exists for the person sitting in front of that screen. Whatever the administrator prefers, **the user has a right to some privacy, and at the very least a right to know when they are being observed.**

That's why BeauCold:

- **Runs as a normal user.** No `sudo`, no root, no admin password. If you can log in, you can run it.
- **Only watches, never tampers.** It reads what your account is already allowed to read and tells you what it sees. It doesn't block, kill, or modify anyone else's tools.
- **Keeps your own files yours.** Folders you choose get encrypted with a password only you know, so a remote viewer or the next person at the machine can't just browse them.

---

## 🧊 Why "Cold"?

Because it sits quietly in the background, sips CPU, and keeps an icy stare on your ports so nothing warms up without you knowing.

*(It watches and warns; it doesn't slam doors for you. Yet.)*

And yes, the name doesn't make much sense. That's the fun part. 😄

---

## ✨ Features

### 👁️ Remote-access alerts
- Watches incoming connections on **VNC** (ports 5900–5999), **SSH** (22), **RDP** (3389), and any **custom ports** you add.
- Reads the **x11vnc log** to catch viewers and match them to connections.
- Detects **remote login sessions** on your own account via `loginctl`.
- Pops up an alert and a desktop notification the moment something new shows up.
- Mark a connection as **trusted** (and revoke that trust whenever you like).
- Pick a security level: **Relaxed**, **Normal**, **Strict**, or **Custom**.

### 🔐 Encrypted folders
- Powered by [gocryptfs](https://github.com/rfjakob/gocryptfs). Your folder stays at its usual path (e.g. `~/Private`). Unlock to mount it, lock to unmount it.
- The first import is **verified with checksums** before your original folder is swapped out.
- Change the password for all folders at once, remove encryption from any single folder, and safely resume after an interruption.
- Checks for free space before starting.
- Can install gocryptfs for you into your home folder (Ubuntu/Debian).

### 🙂 Face unlock (optional)
- Enroll your face with an **infrared camera**. On a match, BeauCold fetches your folder password from your desktop keyring.
- Purely a convenience. Your normal password always works.

### 🔄 Verified updates
- Checks for new builds, verifies each download's **SHA-256**, test-runs the new executable, swaps it in, and restarts.
- If the restart fails, the previous version is put back.

### 📜 Audit log
- Every important event is written to a private, self-rotating log file.

---

## 📦 Install

> **Heads-up:** the rename is fresh. The executable, window title, and data folders are still called **`screenguard`** for now.

### Requirements

> 🐧 **BeauCold is Linux-only.** It relies on Linux-specific pieces (`/proc`, `loginctl`, FUSE, V4L2 cameras), so there is no Windows or macOS version.

- Linux **x86_64** with a graphical desktop
- For encrypted folders: `gocryptfs` (BeauCold can install it for you), `rsync`, and FUSE (`/dev/fuse` plus `fusermount3` or `fusermount`)
- For updates: `curl`
- For face unlock: an infrared camera, `python3-secretstorage`, and an OpenCV environment with the YuNet and SFace models under `~/.local/share/screenguard-face`

### Option 1: download a release
Grab the latest `screenguard-linux-x86_64.tar.gz` and its `SHA256SUMS` from the [Releases page](https://github.com/SolarianDuck/NoTrustDefender/releases), then:

```bash
sha256sum -c SHA256SUMS
```

```bash
tar -xzf screenguard-linux-x86_64.tar.gz
```

```bash
./screenguard
```

### Option 2: build from source
You need Rust 1.75 or newer.

```bash
git clone https://github.com/SolarianDuck/NoTrustDefender.git && cd NoTrustDefender
```

```bash
cargo build --release
```

```bash
python3 install-user.py
```

`install-user.py` copies the build to `~/.local/share/screenguard-app/bin/` and adds an autostart entry so BeauCold starts (minimized) every time you sign in. Still no admin rights needed.

---

## 🚀 Usage

```
screenguard [OPTIONS]

  --gui          Open on the Monitor tab (default)
  --settings     Open on the Settings tab
  --version, -V  Print version and exit
  --help, -h     Print help
```

The app has three tabs:

| Tab | What it's for |
| --- | --- |
| **Monitor** | Live connection feed, detector switches, trusted connections |
| **Vault** | Pick folders to encrypt, lock and unlock them, review backups |
| **Settings** | Security level, custom port rules, theme, gocryptfs, face unlock, password, updates |

> **Note:** logging out does **not** lock your encrypted folders. Use **Lock directories** in the Vault tab when you're done.

---

## 🗂️ Where your files live

| What | Path |
| --- | --- |
| Settings | `~/.config/screenguard/settings.ini` |
| Audit log | `~/.local/share/screenguard/audit.log` |
| Encrypted storage | `~/.local/share/screenguard/vault/` |
| Face profile | `~/.local/share/screenguard-face/` |
| Installed app | `~/.local/share/screenguard-app/bin/screenguard` |

**Back up the whole `vault/` folder** (including every `cipher/gocryptfs.conf`). Without it, your encrypted files can't be recovered.

---

## ⚠️ Honest security notes

- **BeauCold detects, it doesn't block.** It tells you someone is connected; ending that connection is up to you.
- **Coverage depends on what your account can read.** If the system hides `/proc/net/tcp` or the x11vnc log from you, the app shows a "limited coverage" warning instead of pretending all is well.
- **The first import keeps a plaintext backup** of your original folder until you delete it yourself. Check your encrypted folder, then remove the backup (and empty the trash).
- **There is no forgotten-password reset.** Lose the password, lose the files.
- **Face unlock is convenience, not extra security.** Anything that can read your unlocked keyring can read the saved password.
- **A root user can still see everything.** No user-level tool can stop an administrator with full control of the machine. BeauCold's job is to make sure you *know*.

For the full details on encrypted folders, see [VAULT.md](VAULT.md).

---

## 🛠️ How it works

```
                ┌──────────────────────────┐
                │      BeauCold GUI        │
                │   (Rust + iced, no GPU)  │
                └──────┬───────────┬───────┘
                       │           │
        every 0.5 s    │           │   on demand
                       ▼           ▼
   ┌───────────────────────┐   ┌──────────────────────┐
   │      Watcher          │   │       Vault          │
   │ /proc/net/tcp, tcp6   │   │ gocryptfs mounts     │
   │ /var/log/x11vnc.log   │   │ rsync verification   │
   │ loginctl sessions     │   │ face unlock + keyring│
   └──────────┬────────────┘   └──────────┬───────────┘
              ▼                           ▼
     alerts + notifications         audit log (private,
                                    self-rotating)
```

---

## 🧪 Development

Run the test suite:

```bash
cargo test
```

Some tests are skipped by default because they need a real FUSE mount or the network. To run the full encrypted-folder round trip on a FUSE-enabled machine:

```bash
cargo test --offline --test m1_vault real_mount_same_path_roundtrip -- --ignored --nocapture
```

Every push to `main` runs the tests, builds a release, uploads it with its SHA-256 checksum, and publishes a GitHub Release.

---

## 📄 License

BeauCold is released under the [MIT License](LICENSE).

You're free to use, modify, and share the code, in any project, as long as you **keep the copyright notice crediting SolarianDuck and the BeauCold contributors**. That's all we ask. 🙌

<div align="center">

*Stay cold. Stay aware.* 🧊

Made with ❤️ by the BeauCold community, for the community.

</div>
