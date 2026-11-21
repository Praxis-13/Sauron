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

**The community app for people who share computers.**

Built by the community, for the community: privacy you can trust today,
and the everyday tools we're missing, starting with sending files straight to another workstation.

🐧 **Linux only** · 🔓 No admin rights needed · Maintained with ❤️ by the community and [Praxis Club](https://github.com/Praxis-13)

[![Build](https://github.com/Praxis-13/BeauCold/actions/workflows/publish.yml/badge.svg)](https://github.com/Praxis-13/BeauCold/actions/workflows/publish.yml)
[![Release](https://img.shields.io/github/v/release/Praxis-13/BeauCold?include_prereleases&label=release)](https://github.com/Praxis-13/BeauCold/releases)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-informational)
![Rust](https://img.shields.io/badge/rust-1.75%2B-orange)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

## ❓ Why does BeauCold exist?

In school labs, coding campuses, libraries and offices, a lot of us work on computers we don't own. Someone else installed the software and holds the keys, and the basics we need every day are missing:

- **Privacy.** Someone can quietly open a session and watch your screen, and you'd never know.
- **Your own files.** The next person at the machine, or anyone looking in remotely, can browse what you leave behind.
- **Working together.** Moving a file to the workstation next to you still means a USB stick, an email to yourself, or a slow cloud upload.

BeauCold is one app that fills these gaps, and it grows with what the community asks for. Whatever the administrator prefers, **the person at the keyboard deserves some privacy, and at the very least the right to know when they're being observed.**

Everything in BeauCold follows the same rules:

- **Runs as a normal user.** No `sudo`, no root, no admin password. If you can log in, you can use it.
- **Your data stays yours.** Encrypted with a password only you know, never uploaded anywhere, no tracking or telemetry.
- **Never tampers.** It reads what your account is already allowed to read and tells you what it sees. It doesn't block, kill or change anyone else's tools.
- **Open and community-driven.** MIT licensed, maintained by the community and [Praxis Club](https://github.com/Praxis-13), and what gets built next is decided with the people who use it.

---

## 🧭 What's inside

| | What it does | Status |
| --- | --- | --- |
| 👁️ **Privacy watch** | Alerts when someone views your screen remotely, takes a screenshot, or captures your screen | ✅ Available |
| 🔐 **Encrypted folders** | Keeps chosen folders encrypted at their usual place, unlocked only with your password | ✅ Available |
| 🙂 **Face unlock** | Opens your folders with your face, using the infrared camera | ✅ Available |
| 🔄 **Signed updates** | Updates itself safely; only releases signed by the project are installed | ✅ Available |
| 📤 **Direct file transfer** | Sends files from your workstation straight to another one, at local-network speed | 🚧 Planned, next up |
| 💡 **Your idea here** | Tell us what you need ([see the roadmap](#roadmap)) | 💬 Open |

---

## 🧊 Why "Cold"?

Because it sits quietly in the background, sips CPU, and keeps an icy stare on your ports so nothing warms up without you knowing.

*(It watches and warns; it doesn't slam doors for you. Yet.)*

And yes, the name doesn't make much sense. That's the fun part. 😄

---

## ✨ Available today

### 👁️ Privacy watch
BeauCold has no "trusted" list on purpose. Every new sign of being watched gets an alert, every time.

- **Screen-sharing programs:** spots running VNC servers (x11vnc, TigerVNC, wayvnc), GNOME and KDE screen sharing, xrdp, classroom tools (**Veyon**, **Epoptes**, iTALC) and remote-support tools (**TeamViewer**, **AnyDesk**, **RustDesk**, **NoMachine**, Chrome Remote Desktop), even when they were started by root or another account.
- **Incoming connections** on **VNC** (5900–5999), **SSH** (22), **RDP** (3389), **Veyon** (11100), **NoMachine** (4000), and any **custom ports** you add.
- **Outgoing connections** that push your screen to someone else: reverse VNC (5500), **Epoptes** (789), **TeamViewer** (5938), **AnyDesk** (7070) and **RustDesk** (21115–21119).
- **Screenshots:** on X11, alerts every time a program takes a picture of your whole screen and names it, whether it's a screenshot tool, a script or screen sharing, even when root started it on your display. Screenshots requested through GNOME's screenshot service or the desktop portal are caught too.
- **Screen capture:** spots programs that keep capturing your screen (video calls, recorders, browsers sharing a tab, `ffmpeg`, `x11vnc`) by how they read the screen rather than by name, plus tools that read straight from the graphics hardware (`fbgrab`, `kmsvnc`, `gpu-screen-recorder` and similar).
- Reads the **x11vnc log** to catch viewers and match them to connections. You can change its location in Settings.
- Detects **remote login sessions** on your own account via `loginctl`.
- Pops up an alert in its own small window, on top of everything even while BeauCold is minimised, plus a desktop notification. The activity feed notes when a sharing program stops.
- Pick a security level: **Relaxed**, **Normal**, **Strict**, or **Custom**.

### 🔐 Encrypted folders
- Powered by [gocryptfs](https://github.com/rfjakob/gocryptfs). Your folder stays at its usual path (e.g. `~/Private`). Unlock to mount it, lock to unmount it.
- The first import is **verified with checksums** before your original folder is swapped out.
- Change the password for all folders at once, remove encryption from any single folder, and safely resume after an interruption.
- **Start over:** *Remove all encryption* turns every folder back into normal files with your password; *Erase vault* deletes everything if you forgot it (after you type ERASE, and never while a folder is unlocked).
- Checks for free space before starting.
- Can install gocryptfs for you into your home folder (Ubuntu/Debian). On other distributions, install it with your package manager.
- A failed first import cleans up after itself, so no hidden encrypted copy is left eating disk space.

### 🙂 Face unlock (optional)
- Enroll your face with an **infrared camera**. On a match, BeauCold fetches your folder password from your desktop keyring.
- Runs entirely inside BeauCold (YuNet and SFace models, no Python or OpenCV). The models download once on first use and must match checksums built into the signed release.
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

<a id="roadmap"></a>

## 🗺️ Roadmap

BeauCold is meant to grow into the toolbox our community needs, one module at a time. Nothing below is in the app yet; these are goals, not promises.

### 📤 Direct file transfer (next up)

Send a file or a whole folder from your workstation straight to someone else's, with no USB stick, no email to yourself and no cloud upload in between.

What we're aiming for:

- **Straight across the local network,** workstation to workstation, so it's as fast as the network allows instead of waiting on an upload and a download.
- **Encrypted from end to end.** Only the person you send to can read it.
- **Nothing arrives uninvited.** The receiver sees who is sending what, and accepts first.
- **Picks up where it left off** if a transfer is interrupted.
- **No admin rights,** like everything else in BeauCold.

### 💡 Ideas we're considering

Ideas, not plans yet. Tell us which ones matter to you:

- Send a quick message or link to another workstation.
- Share a project folder with teammates for the length of a project.
- Carry your BeauCold setup and encrypted folders with you when you change workstations.

### 🤝 Shape what comes next

[Open an issue](https://github.com/Praxis-13/BeauCold/issues) with the tool you're missing, or add a 👍 to an idea you want. Pull requests are welcome too.

---

## 📦 Install

> **Coming from ScreenGuard?** Copies installed before the rename keep updating themselves; each release still publishes the old `screenguard-linux-x86_64.tar.gz` for them. Your settings, encrypted storage and face profile move to their new folders automatically the next time BeauCold starts with your folders locked. Running `install-user.py` again moves the app itself to `~/.local/share/beaucold-app/`.

### Requirements

> 🐧 **BeauCold is Linux-only.** It relies on Linux-specific pieces (`/proc`, `loginctl`, FUSE, V4L2 cameras), so there is no Windows or macOS version.

- Linux **x86_64** with a graphical desktop
- For encrypted folders: `gocryptfs` (BeauCold can install it for you), `rsync`, and FUSE (`/dev/fuse` plus `fusermount3` or `fusermount`)
- For updates: `curl`
- For face unlock: an infrared camera and a desktop keyring (Secret Service). Nothing else to install; the recognition models (about 38 MB) are downloaded once and checked against checksums built into BeauCold

### Option 1: download a release
Grab the latest `beaucold-linux-x86_64.tar.gz` and its `beaucold-linux-x86_64.tar.gz.sha256` from the [Releases page](https://github.com/Praxis-13/BeauCold/releases), then:

```bash
sha256sum -c beaucold-linux-x86_64.tar.gz.sha256
```

```bash
tar -xzf beaucold-linux-x86_64.tar.gz
```

```bash
./beaucold
```

### Option 2: build from source
You need Rust 1.75 or newer.

```bash
git clone https://github.com/Praxis-13/BeauCold.git && cd BeauCold
```

```bash
cargo build --release
```

```bash
python3 install-user.py
```

`install-user.py` copies the build to `~/.local/share/beaucold-app/bin/` and adds an autostart entry so BeauCold starts (minimized) every time you sign in. Still no admin rights needed.

---

## 🚀 Usage

```
beaucold [OPTIONS]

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
| Installed app | `~/.local/share/beaucold-app/bin/beaucold` |

**Back up the whole `vault/` folder** (including every `cipher/gocryptfs.conf`). Without it, your encrypted files can't be recovered.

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

BeauCold is released under the [MIT License](LICENSE). Its interface icons come from [Tabler Icons](https://tabler.io/icons), also MIT licensed ([license](assets/icons/LICENSE)). Face unlock downloads its models from BeauCold's mirror of [OpenCV's model zoo](https://github.com/opencv/opencv_zoo), falling back to the zoo itself: YuNet (MIT) and SFace (Apache 2.0).

You're free to use, modify, and share the code, in any project, as long as you **keep the copyright notice crediting SolarianDuck and the BeauCold contributors**. That's all we ask. 🙌

<div align="center">

*Stay cold. Stay aware.* 🧊

Maintained with ❤️ by the community and [Praxis Club](https://github.com/Praxis-13).

</div>
