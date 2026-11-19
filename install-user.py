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
    release = Path(__file__).resolve().parent / "target/release/screenguard"
    binary = xdg_dir("XDG_DATA_HOME", ".local/share") / "screenguard-app/bin/screenguard"
    autostart = xdg_dir("XDG_CONFIG_HOME", ".config") / "autostart"
    entry = autostart / "beaucold.desktop"
    desktop = ("[Desktop Entry]\nType=Application\nName=BeauCold\n"
               f"Exec=/usr/bin/env SCREENGUARD_LOGIN=1 {exec_argument(binary)} --gui\n"
               "Terminal=false\n")
    with release.open("rb") as source:
        atomic_install(binary, 0o755, lambda out: shutil.copyfileobj(source, out))
    atomic_install(entry, 0o644, lambda out: out.write(desktop.encode()))
    # Remove the entry from before the rename so BeauCold does not start twice.
    (autostart / "screenguard-rust.desktop").unlink(missing_ok=True)
    print(f"Installed {binary}\nSign-in entry {entry}")


if __name__ == "__main__":
    main()
