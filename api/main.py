import os
import uuid
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from src.qr_decoder import decode_qr
from src.risk_engine import analyze_url

app = FastAPI(title="QR Shield AI", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)


@app.get("/health")
def health():
    return {"status": "ok", "service": "QR Shield AI"}


@app.post("/scan")
async def scan_qr(file: UploadFile = File(...)):
    ext = os.path.splitext(file.filename or "")[1].lower()
    if ext not in [".png", ".jpg", ".jpeg", ".bmp", ".webp"]:
        raise HTTPException(status_code=400, detail="Unsupported image format")

    path = os.path.join(UPLOAD_DIR, f"{uuid.uuid4()}{ext}")
    with open(path, "wb") as f:
        f.write(await file.read())

    payload = decode_qr(path)

    if not payload:
        raise HTTPException(status_code=422, detail="Could not decode QR code")

    payload = payload.strip()

    if payload.startswith(("http://", "https://")):
        result = analyze_url(payload)
        return {
            "payload_type": "URL",
            **result,
        }

    return {
        "payload_type": "TEXT",
        "payload": payload,
        "verdict": "Unknown",
        "risk_score": None,
        "reasons": ["QR payload is not a URL; manual review recommended"],
    }


# Serve the static frontend (index.html, scanner.html, style.css, JS, etc.)
# Mounted at "/" AFTER /scan so /scan keeps working.
app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")
