# Security

This repository exists so people can check evidence packs without trusting the tester. A bug that lets a tampered, re-signed, replayed or wrongly classified pack pass verification is the most serious kind of bug here.

## Reporting

Email **drills@closuredrill.com** (also listed at [closuredrill.com/.well-known/security.txt](https://closuredrill.com/.well-known/security.txt)), or use GitHub's private vulnerability reporting on this repository if it is enabled. Please don't open a public issue for a way to make a bad pack pass.

Useful to include: the pack (or the smallest one that shows the problem), the exact command you ran, what the verifier printed, and what you expected.

## Signing keys

The production key ids are listed in [published-keys.json](published-keys.json), mirrored from [closuredrill.com/.well-known/act-keys.json](https://closuredrill.com/.well-known/act-keys.json). Your statement of work is the stronger source. If a key is ever lost or copied, it will be marked retired in both places with the date, and customers whose packs it signed will be told.
