#!/bin/bash

echo "============================================================"
echo "   PHISH-SHIELD AI: Single Folder Launcher"
echo "============================================================"

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

if ! command -v python3 &> /dev/null
then
    echo "[!] Python3 could not be found. Please install Python3."
    exit 1
fi

echo "[*] Checking and installing Python dependencies..."
python3 -m pip install -r requirements.txt --quiet

echo "[*] Initializing Machine Learning Model & Dataset..."
python3 ml_model.py

echo "[*] Starting FastAPI Backend Server on http://localhost:8000 ..."
python3 app.py &
BACKEND_PID=$!

sleep 2

echo "[*] Opening Website Dashboard in Browser..."
if command -v open &> /dev/null
then
    open "http://localhost:8000"
elif command -v xdg-open &> /dev/null
then
    xdg-open "http://localhost:8000"
fi

echo "============================================================"
echo "   Server running (PID: $BACKEND_PID)."
echo "   Press Ctrl+C to stop."
echo "============================================================"

wait $BACKEND_PID
