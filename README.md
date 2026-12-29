# Nexora — Bharat Trust Log (GW-4) | Local Demo

A simplified, runnable prototype based on the uploaded INCURSION 2027 idea deck.

## Quick start (Windows)
1. Install **Node.js LTS** from https://nodejs.org/ if it is not already installed.
2. Extract this ZIP to a normal folder.
3. Double-click **START.bat**.
4. Wait for the terminal to say `Bharat Trust Log is running at http://localhost:3000`.
5. Open that address in Chrome/Edge.
6. Keep the black terminal window open while using the app. Close it to stop the server.

If double-clicking does not work: open Command Prompt in the extracted folder and run:
    npm start

## Quick start (Mac / Linux)
Open a terminal in this folder and run:
    npm start
Then visit http://localhost:3000.

## What the demo includes
- Synthetic certificate / land extract / RTI record intake.
- SHA-256 record hashing and append-only local log.
- Merkle tree root and inclusion proof verification.
- Ed25519-signed tree-head checkpoint.
- Append-only correction and revocation version chain.
- Audit activity list and a demo-only insider tampering simulation.
- JSON export of records and checkpoint.

## Important prototype limits
This is a hackathon demonstration, not a production government system. It uses local JSON storage and synthetic records. It does not yet implement real QR-code scanning, independent witness servers / gossip, Keycloak MFA and role-based access, AES-256 object storage, mobile Flutter app, or live department integrations. Offline verification is not claimed by this version. Do not enter real citizen personal data.

The signing key and records are created in the `data` folder on first run. Keep that folder safe if you want to preserve your local demo data and checkpoint identity.
