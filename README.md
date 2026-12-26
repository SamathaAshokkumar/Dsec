# Dsec

Privacy-first shopping intent rewards. This repository contains the Dsec browser-local encryption prototype and brand campaign dashboard.

The MVP keeps normalized shopping signals in an AES-256-GCM encrypted IndexedDB vault on the user's device. The backend stores brand campaign metadata only. Tracking is opt-in and starts disabled.

This is a development prototype, not a production anonymity system. Blind signatures, anonymous wallet redemption, escrow, payouts, anti-bot proofs and independently audited unlinkability are not implemented. Do not process real rewards or money using this build.

See `docs/SECURITY-MODEL.md` for threat boundaries and `docs/SETUP.md` for local setup.