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
BeauCold has no "trusted" list on purpose. Every new sign of being watched gets an alert, every time.

- **Screen-sharing programs:** spots running VNC servers (x11vnc, TigerVNC, wayvnc), GNOME and KDE screen sharing, xrdp, classroom tools (**Veyon**, **Epoptes**, iTALC) and remote-support tools (**TeamViewer**, **AnyDesk**, **RustDesk**, **NoMachine**, Chrome Remote Desktop), even when they were started by root or another account.
- **Incoming connections** on **VNC** (5900–5999), **SSH** (22), **RDP** (3389), **Veyon** (11100), **NoMachine** (4000), and any **custom ports** you add.
- **Outgoing connections** that push your screen to someone else: reverse VNC (5500), **Epoptes** (789), **TeamViewer** (5938), **AnyDesk** (7070) and **RustDesk** (21115–21119).
- Reads the **x11vnc log** to catch viewers and match them to connections. You can change its location in Settings.
- Detects **remote login sessions** on your own account via `loginctl`.
- Pops up an alert and a desktop notification the moment something new shows up, and notes in the feed when a sharing program stops.
- Pick a security level: **Relaxed**, **Normal**, **Strict**, or **Custom**.

### 🔐 Encrypted folders
- Powered by [gocryptfs](https://github.com/rfjakob/gocryptfs). Your folder stays at its usual path (e.g. `~/Private`). Unlock to mount it, lock to unmount it.
- The first import is **verified with checksums** before your original folder is swapped out.
- Change the password for all folders at once, remove encryption from any single folder, and safely resume after an interruption.
- Checks for free space before starting.
- Can install gocryptfs for you into your home folder (Ubuntu/Debian). On other distributions, install it with your package manager.
- A failed first import cleans up after itself, so no hidden encrypted copy is left eating disk space.

### 🙂 Face unlock (optional)
- Enroll your face with an **infrared camera**. On a match, BeauCold fetches your folder password from your desktop keyring.
- Purely a convenience. Your normal password always works.

### 🔄 Signed updates
- Every release is **signed** (Ed25519). BeauCold only installs an update whose signature matches the key built into it, so even someone who took over the download server couldn't push a fake one.
- The signature covers the build number too, so nobody can pass off an old release as a new one.
- Checks the download's **SHA-256** against the signed record, test-runs the new executable, swaps it in, and restarts.
- If the restart fails, the previous version is put back.
- Builds you compile yourself don't update themselves, so a released version never replaces your own build.

### 📜 Audit log
- Every important event is written to a private, self-rotating log file.

---

## 📦 Install

> **Heads-up:** the executable is still called **`screenguard`**, so copies that are already installed keep updating themselves. Everything else is BeauCold. If you used BeauCold back when it was ScreenGuard, your settings, encrypted storage and face profile move to their new folders automatically the next time it starts with your folders locked.

### Requirements

> 🐧 **BeauCold is Linux-only.** It relies on Linux-specific pieces (`/proc`, `loginctl`, FUSE, V4L2 cameras), so there is no Windows or macOS version.

- Linux **x86_64** with a graphical desktop
- For encrypted folders: `gocryptfs` (BeauCold can install it for you), `rsync`, and FUSE (`/dev/fuse` plus `fusermount3` or `fusermount`)
- For updates: `curl`
- For face unlock: an infrared camera, `python3-secretstorage`, and an OpenCV environment with the YuNet and SFace models under `~/.local/share/beaucold-face`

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
| **Monitor** | Live feed of alerts, detector switches, test alert |
| **Vault** | Pick folders to encrypt, lock and unlock them, review backups |

The window follows macOS conventions: a sidebar, grouped settings, and its own title bar with close, minimize and zoom buttons (double-click the title bar to zoom; drag the corner grip to resize). Animations run only while the window has focus, and **Reduce motion** in Settings turns them off.
| **Settings** | Security level, custom port rules, x11vnc log location, appearance, reduce motion, gocryptfs, face unlock, password, updates |

> **Note:** logging out does **not** lock your encrypted folders. Use **Lock directories** in the Vault tab when you're done.

---

## 🗂️ Where your files live

| What | Path |
| --- | --- |
| Settings | `~/.config/beaucold/settings.ini` |
| Audit log | `~/.local/share/beaucold/audit.log` |
| Encrypted storage | `~/.local/share/beaucold/vault/` |
| Face profile | `~/.local/share/beaucold-face/` |
| Installed app | `~/.local/share/screenguard-app/bin/screenguard` |

**Back up the whole `vault/` folder** (including every `cipher/gocryptfs.conf`). Without it, your encrypted files can't be recovered.

---

## ⚠️ Honest security notes

- **BeauCold detects, it doesn't block.** It tells you someone is connected; ending that connection is up to you.
- **Coverage depends on what your account can read.** If the system hides `/proc/net/tcp`, the x11vnc log, or other users' programs (`/proc` mounted with `hidepid`), the app shows a "limited coverage" warning instead of pretending all is well.
- **Program detection goes by name.** A renamed or custom-built tool, or a screen capture with no network connection, can slip past it.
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
   │ running programs      │   │ rsync verification   │
   │ x11vnc log, loginctl  │   │ face unlock + keyring│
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

Every push to `main` runs the tests, builds a release, signs it, uploads it with its SHA-256 checksum, and publishes a GitHub Release. Code must pass `cargo fmt --check` before a release is published, so run `cargo fmt` before you push. `clippy` warnings are reported but don't block a release.

### 🔑 Release signing key (maintainers)

Releases are signed in CI. Set the key up once, on your own machine, and never commit it:

```bash
openssl genpkey -algorithm ed25519 -out beaucold-update.pem
```

```bash
openssl pkey -in beaucold-update.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'; echo
```

Then, in the GitHub repository's **Settings → Secrets and variables → Actions**:

| Name | Kind | Value |
| --- | --- | --- |
| `BEAUCOLD_UPDATE_SIGNING_KEY` | Secret | The whole contents of `beaucold-update.pem` |
| `BEAUCOLD_UPDATE_PUBLIC_KEY` | Variable | The 64-character hex line printed by the second command |

The publish job refuses to run without both, and checks that they belong together. **Keep an offline backup of `beaucold-update.pem`.** If it's lost, installed copies can't verify new releases and everyone has to reinstall by hand.

---

## 📄 License

BeauCold is released under the [MIT License](LICENSE). Its interface icons come from [Tabler Icons](https://tabler.io/icons), also MIT licensed ([license](assets/icons/LICENSE)).

You're free to use, modify, and share the code, in any project, as long as you **keep the copyright notice crediting SolarianDuck and the BeauCold contributors**. That's all we ask. 🙌

<div align="center">

*Stay cold. Stay aware.* 🧊

Made with ❤️ by the BeauCold community, for the community.

</div>
