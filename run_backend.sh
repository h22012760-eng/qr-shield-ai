#!/bin/bash
cd /root/qr-shield-ai
source .venv/bin/activate
uvicorn api.main:app --host 127.0.0.1 --port 8000
