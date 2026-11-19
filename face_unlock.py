#!/usr/bin/env python3
"""Enroll and check a face locally using a monochrome Linux camera."""

import argparse
import errno
import fcntl
import os
from pathlib import Path
import tempfile
import time
import struct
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


# BeauCold passes its face folder; standalone runs use the default location.
DATA = Path(os.environ.get("BEAUCOLD_FACE_DIR") or Path.home() / ".local/share/beaucold-face")
PROFILE = DATA / "face.npy"
MIN_SIMILARITY = 0.50


def recognize(camera, action):
    import cv2
    import numpy as np

    cv2.setNumThreads(4)
    enrolling = action in {"enroll", "setup"}
    if enrolling and PROFILE.exists():
        raise SystemExit("A profile already exists. Run forget before enrolling again.")
    if not enrolling and not PROFILE.exists():
        raise SystemExit("Run enroll once before verifying.")
    reference = None if enrolling else np.load(PROFILE, allow_pickle=False)
    if reference is not None and (reference.shape != (128,) or not np.isfinite(reference).all()
                                  or not np.isclose(np.linalg.norm(reference), 1)):
        raise SystemExit("Invalid face profile. Run forget and enroll again.")
    models = DATA / "models"
    detector = cv2.FaceDetectorYN.create(str(models / "face_detection_yunet_2023mar.onnx"),
                                         "", (640, 360), 0.80)
    recognizer = cv2.FaceRecognizerSF.create(str(models / "face_recognition_sface_2021dec.onnx"), "")
    contrast = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    capture = cv2.VideoCapture(str(camera), cv2.CAP_V4L2)
    samples = []
    matches = 0
    misses = 0
    usable = 0
    last_sample = 0.0
    try:
        if not capture.isOpened():
            raise SystemExit("Cannot open the camera. Close other camera applications and retry.")
        print("Look at the infrared camera with only your face in view.", flush=True)
        start = time.monotonic()
        deadline = start + (15 if enrolling else 6)
        prompted = False
        while time.monotonic() < deadline:
            ok, frame = capture.read()
            if not ok:
                raise SystemExit("The camera did not return an image.")
            # The IR emitter on this camera pulses on alternating exposures.
            # Skip unlit frames before detection so they do not erase a valid run.
            preview = frame[::8, ::8, 0]
            low, high = np.percentile(preview, (5, 99))
            if high < 32 and high - low < 20:
                continue
            detector.setInputSize((frame.shape[1], frame.shape[0]))
            _, faces = detector.detect(frame)
            if faces is None:
                # Improve landmark detection on dim IR images. Align and encode
                # the original image to stay compatible with saved profiles.
                enhanced = contrast.apply(frame[:, :, 0])
                _, faces = detector.detect(cv2.cvtColor(enhanced, cv2.COLOR_GRAY2BGR))
            if faces is None:
                if not prompted and time.monotonic() - start > 1.5:
                    print("Move closer and look straight at the IR camera.", flush=True)
                    prompted = True
                continue
            if len(faces) != 1:
                raise SystemExit("Multiple faces detected. Try again with only your face in view.")
            crop = recognizer.alignCrop(frame, faces[0])
            vector = recognizer.feature(crop).flatten()
            length = np.linalg.norm(vector)
            if not np.isfinite(length) or length == 0:
                continue
            vector /= length
            usable += 1
            if enrolling:
                now = time.monotonic()
                if now - last_sample < 0.18:
                    continue
                if samples and vector @ samples[0] < MIN_SIMILARITY:
                    continue
                samples.append(vector)
                last_sample = now
                if len(samples) == 5:
                    break
                continue
            if vector @ reference >= MIN_SIMILARITY:
                matches += 1
                if matches == 3:
                    break
            else:
                matches = 0
                misses += 1
                if misses == 3:
                    raise SystemExit("Face did not match across three usable exposures.")
        else:
            if usable:
                raise SystemExit("Could not get a consistent match. Face the camera and try again.")
            raise SystemExit("No clear face detected. Check the camera shutter and face the IR camera.")
    finally:
        capture.release()
    if enrolling:
        template = np.mean(samples, axis=0)
        template /= np.linalg.norm(template)
        with tempfile.NamedTemporaryFile(dir=DATA) as tmp:
            np.save(tmp, template, allow_pickle=False)
            tmp.flush()
            os.link(tmp.name, PROFILE)
        print("Face enrolled.")
    else:
        print("Face matched.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "enroll", "verify", "forget", "setup"],
                        nargs="?", default="check", help="setup is an alias for enroll")
    parser.add_argument("--device", type=Path, help="select among monochrome cameras")
    args = parser.parse_args()
    if args.action == "forget":
        PROFILE.unlink(missing_ok=True)
        print("Local face profile cleared.")
        return
    python = DATA / "venv/bin/python"
    if args.action != "check" and Path(sys.prefix) != python.parent.parent:
        os.execv(python, [str(python), str(Path(__file__).resolve()), *sys.argv[1:]])
    candidates = discover()
    if args.device:
        candidates = [p for p in candidates if p.resolve() == args.device.resolve()]
    if len(candidates) != 1:
        raise SystemExit("Select one accessible monochrome capture device using --device."
                         if candidates else "No matching accessible monochrome camera found.")
    camera = candidates[0]
    print(f"Infrared candidate: {camera}", flush=True)
    if args.action != "check":
        recognize(camera, args.action)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"Face check: {error}")
    except KeyboardInterrupt:
        sys.exit("Interrupted.")
