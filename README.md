# 01 — SecureLogin

A deliberately vulnerable authentication system built for learning web application security.

## What this is

This project demonstrates common authentication vulnerabilities found in real-world applications. It exists in two versions:

- `vulnerable/` — the broken version, with real security flaws
- `secure/` — the fixed version, with proper security controls
- `exploits/` — attack scripts that demonstrate each vulnerability
- `writeup.md` — full technical explanation of every vulnerability and fix

## Vulnerabilities covered

- Username enumeration via inconsistent error messages
- No rate limiting (brute force possible)
- Plaintext password storage
- Predictable session tokens
- Broken password reset flow

## Stack

Python 3 · Flask · SQLite · plain HTML/CSS

## Educational use only

This application is intentionally insecure. Run it only on your local machine. Never deploy it to the internet.
