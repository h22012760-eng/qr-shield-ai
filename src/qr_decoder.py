import cv2
from pyzbar.pyzbar import decode


def decode_qr(image_path: str):
    img = cv2.imread(image_path)
    if img is None:
        return None

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

    # Try grayscale first
    results = decode(gray)
    if not results:
        results = decode(img)

    # Fallback: resize if image is very small or very large
    if not results:
        h, w = gray.shape
        if max(h, w) < 300:
            scaled = cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
            results = decode(scaled)
        elif max(h, w) > 1500:
            scaled = cv2.resize(gray, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA)
            results = decode(scaled)

    # Fallback: thresholding for noisy/blurry QRs
    if not results:
        _, thresh = cv2.threshold(gray, 128, 255, cv2.THRESH_BINARY)
        results = decode(thresh)

    if results:
        return results[0].data.decode("utf-8", errors="replace")

    return None
