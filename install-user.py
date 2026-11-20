#!/usr/bin/env python3
"""Install the release build and start BeauCold at each graphical login."""
import os
from pathlib import Path
import shutil
import tempfile


def atomic_install(destination, mode, write):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            write(out)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            out.close()
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)


def xdg_dir(name, fallback):
    value = Path(os.environ.get(name, ""))
    return value if value.is_absolute() else Path.home() / fallback


def exec_argument(path):
    text = str(path)
    if any(ord(c) < 32 for c in text):
        raise ValueError("The installation path contains a control character")
    # Desktop-entry string escaping is decoded before Exec argument quoting.
    quoted = "".join(("\\" + c) if c in '\\"$`' else c for c in text)
    return '"' + quoted.replace("\\", "\\\\").replace("%", "%%") + '"'


def main():
    release = Path(__file__).resolve().parent / "target/release/beaucold"
    binary = xdg_dir("XDG_DATA_HOME", ".local/share") / "beaucold-app/bin/beaucold"
    legacy = xdg_dir("XDG_DATA_HOME", ".local/share") / "screenguard-app/bin/screenguard"
    autostart = xdg_dir("XDG_CONFIG_HOME", ".config") / "autostart"
    data = xdg_dir("XDG_DATA_HOME", ".local/share")
    icon = data / "icons/hicolor/512x512/apps/beaucold.png"
    launcher = data / "applications/beaucold.desktop"
    entry = autostart / "beaucold.desktop"
    common = ("[Desktop Entry]\nType=Application\nName=BeauCold\n"
              "Icon=beaucold\nStartupWMClass=beaucold\nTerminal=false\n")
    desktop = common + f"Exec=/usr/bin/env SCREENGUARD_LOGIN=1 {exec_argument(binary)} --gui\n"
    menu = (common + "Comment=Remote-access alerts and encrypted folders\n"
            "Categories=Utility;Security;\n"
            f"Exec={exec_argument(binary)} --gui\n")
    with release.open("rb") as source:
        atomic_install(binary, 0o755, lambda out: shutil.copyfileobj(source, out))
    with (Path(__file__).resolve().parent / "assets/beaucold.png").open("rb") as source:
        atomic_install(icon, 0o644, lambda out: shutil.copyfileobj(source, out))
    atomic_install(entry, 0o644, lambda out: out.write(desktop.encode()))
    atomic_install(launcher, 0o644, lambda out: out.write(menu.encode()))
    # Remove the entry and program from before the rename so BeauCold does not
    # start twice. A copy that is running now keeps running until sign-out.
    (autostart / "screenguard-rust.desktop").unlink(missing_ok=True)
    if legacy.is_file() and not legacy.is_symlink():
        legacy.unlink()
        for folder in (legacy.parent, legacy.parent.parent):
            try:
                folder.rmdir()
            except OSError:
                break
    print(f"Installed {binary}\nSign-in entry {entry}\nLauncher {launcher}\nIcon {icon}")


if __name__ == "__main__":
    main()
