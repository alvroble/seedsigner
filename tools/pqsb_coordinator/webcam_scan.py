#!/usr/bin/env python3
"""Reads the SeedSigner's QR with a webcam, in a preview window. Run by core.read_webcam as its own process, because
on macOS a window must belong to a program's main thread, which the TUI already owns.

Writes one JSON object per line to stdout:
    {"status": "..."}                 progress, for the coordinator's status line
    {"parts": ["ur:...", ...]}        done: every distinct part read (or the one non-UR QR)
    {"error": "..."}                  failed or cancelled
Esc or q in the window cancels.

    python3 webcam_scan.py [--camera N] [--timeout SECONDS]
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "..", "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

WINDOW = "PQSB coordinator: show the SeedSigner's QR (Esc cancels)"


def emit(**kw):
    print(json.dumps(kw), flush=True)


def no_camera_message() -> str:
    msg = "the webcam did not open"
    if sys.platform == "darwin":
        msg += (": allow the camera for the app this runs in (Terminal, iTerm, VS Code...) in System Settings > "
                "Privacy & Security > Camera, then quit and reopen that app")
    return msg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--camera", default=os.environ.get("PQSB_WEBCAM", "0"),
                    help="camera number, or a video file (for testing)")
    ap.add_argument("--timeout", type=float, default=180)
    args = ap.parse_args()

    os.environ.setdefault("OPENCV_LOG_LEVEL", "ERROR")
    try:
        import cv2
        from pyzbar import pyzbar
        from pyzbar.pyzbar import ZBarSymbol
    except ImportError:
        emit(error="the webcam needs: pip install opencv-python pyzbar (and the zbar library)")
        return 1
    from seedsigner.helpers.ur2.ur_decoder import URDecoder

    cam = cv2.VideoCapture(int(args.camera) if args.camera.isdigit() else args.camera)
    if not cam.isOpened():
        emit(error=no_camera_message())
        return 1

    dec, seen, last_static = URDecoder(), [], None
    start = last_frame = time.time()
    cv2.namedWindow(WINDOW, cv2.WINDOW_NORMAL)
    emit(status="camera on: hold the SeedSigner's QR up to it (see the preview window)")
    try:
        while time.time() - start < args.timeout:
            ok, frame = cam.read()
            if not ok:
                if time.time() - last_frame > 5:
                    emit(error=no_camera_message() + " (no picture for 5 s)")
                    return 1
                time.sleep(0.05)
                continue
            last_frame = time.time()

            # QR codes only: zbar's other symbologies (EAN, DataBar...) find false barcodes in a dense QR, and one of
            # those read as the whole result is "not a PQSB vault export".
            codes = pyzbar.decode(frame, symbols=[ZBarSymbol.QRCODE])
            for code in codes:
                x, y, w, h = code.rect
                cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 200, 0), 3)
                text = code.data.decode(errors="ignore").strip()
                if not text.lower().startswith("ur:"):
                    # A static QR (an address, base64, an xpub). Not once an animated UR has started: then it is a
                    # misread or something else in view. Taken only when read twice in a row.
                    if seen:
                        continue
                    if text == last_static:
                        emit(parts=[text])
                        return 0
                    last_static = text
                    continue
                if text not in seen:
                    try:
                        if dec.receive_part(text.lower()) is False:
                            continue        # a part the decoder rejects (another UR, or a failed checksum)
                    except Exception:
                        continue
                    seen.append(text)
                    emit(status=f"read {dec.estimated_percent_complete():.0%} ({len(seen)} parts)")
                if dec.is_complete():
                    emit(parts=seen)
                    return 0

            # A mirrored preview is easier to aim; the overlay is drawn after mirroring so it reads normally
            preview = cv2.flip(frame, 1)
            label = f"{dec.estimated_percent_complete():.0%} read, {len(seen)} parts" if seen else \
                ("QR found" if codes else "no QR in view")
            cv2.putText(preview, label, (16, 40), cv2.FONT_HERSHEY_SIMPLEX, 1.0, (0, 0, 0), 5)
            cv2.putText(preview, label, (16, 40), cv2.FONT_HERSHEY_SIMPLEX, 1.0, (0, 220, 0), 2)
            cv2.imshow(WINDOW, preview)
            key = cv2.waitKey(1) & 0xFF
            if key in (27, ord("q")):
                emit(error="cancelled")
                return 1
            try:
                if cv2.getWindowProperty(WINDOW, cv2.WND_PROP_VISIBLE) < 1:
                    emit(error="cancelled")
                    return 1
            except cv2.error:
                pass
        emit(error="timed out waiting for the QR")
        return 1
    finally:
        cam.release()
        cv2.destroyAllWindows()
        cv2.waitKey(1)


if __name__ == "__main__":
    sys.exit(main())
