# Flask Login System with Brute-Force Protection

A beginner cybersecurity project demonstrating a login system
with IP-based rate limiting and lockout protection.

## Features
- SHA-256 password hashing
- Sliding-window brute-force detection
- IP lockout after 5 failed attempts
- Live attempt counter in the UI

## Run locally
pip install -r requirements.txt
python app.py