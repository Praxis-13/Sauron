#!/usr/bin/env python3
"""Discover a monochrome Linux camera and configure Howdy on Ubuntu 22.04."""

import argparse
import errno
import fcntl
import os
from pathlib import Path
import platform
import pwd
import struct
import subprocess
import sys


def capture_formats(device):
    # Linux V4L2 VIDIOC_ENUM_FMT, struct v4l2_fmtdesc (64 bytes).
    formats = []
    with device.open("rb", buffering=0) as camera:
        while True:
            descriptor = bytearray(64)
            struct.pack_into("=II", descriptor, 0, len(formats), 1)
            try:
                fcntl.ioctl(camera, 0xC0405602, descriptor)
            except OSError as error:
                if error.errno == errno.EINVAL:
                    return formats
                raise
            formats.append(descriptor[44:48].decode("ascii", errors="replace"))


def discover():
    stable = {p.resolve(): p for p in sorted(Path("/dev/v4l/by-path").glob("*"))}
    candidates = []
    for device in sorted(Path("/dev").glob("video[0-9]*")):
        try:
            formats = capture_formats(device)
        except OSError as error:
            print(f"{device}: {error.strerror}", file=sys.stderr)
            continue
        if not formats:
            continue
        path = stable.get(device, device)
        print(f"{device} ({', '.join(formats)})  {path}", flush=True)
        if set(formats) <= {"GREY", "Y10 ", "Y12 ", "Y16 "}:
            candidates.append(path)
    return candidates


def admin(*args):
    subprocess.run(["/usr/bin/sudo", "--", *map(str, args)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "setup"], nargs="?", default="check")
    parser.add_argument("--device", type=Path, help="select among monochrome cameras")
    args = parser.parse_args()
    candidates = discover()
    if args.device:
        candidates = [p for p in candidates if p.resolve() == args.device.resolve()]
    if len(candidates) != 1:
        raise SystemExit("Select one accessible monochrome capture device using --device."
                         if candidates else "No matching accessible monochrome camera found.")
    camera = candidates[0]
    print(f"Infrared candidate: {camera}", flush=True)
    if args.action == "check":
        return
    distro = platform.freedesktop_os_release()
    if (distro.get("ID"), distro.get("VERSION_ID")) != ("ubuntu", "22.04"):
        raise SystemExit("Setup supports Ubuntu 22.04.")
    if os.getuid() == 0 or not sys.stdin.isatty():
        raise SystemExit("Run setup in a terminal as the desktop user you want to enroll.")
    if not os.access("/usr/bin/sudo", os.X_OK):
        raise SystemExit("This account cannot run sudo. Ask your PC administrator to set up Howdy.")
    user = pwd.getpwuid(os.getuid()).pw_name
    print(f"Setup will configure Howdy's system-wide camera and enroll {user}. "
          "Ubuntu's Howdy package enables face authentication for services using common-auth, "
          "including the lock screen and sudo. Your password remains available.")
    if input("Continue [y/N]? ").strip().lower() != "y":
        return
    howdy = Path("/usr/bin/howdy")
    if not howdy.is_file():
        admin("/usr/bin/add-apt-repository", "ppa:boltgolt/howdy")
        admin("/usr/bin/apt-get", "update")
        admin("/usr/bin/apt-get", "install", "howdy")
    admin(howdy, "-U", user, "set", "device_path", camera)
    print("Look directly at the camera for enrollment.", flush=True)
    admin(howdy, "-U", user, "add")
    print("Starting Howdy's recognition preview. Check that it recognizes you, "
          "then close the preview and try unlocking your screen.", flush=True)
    admin(howdy, "-U", user, "test")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, EOFError) as error:
        sys.exit(f"Face unlock: {error}")
    except KeyboardInterrupt:
        sys.exit("Setup interrupted.")
