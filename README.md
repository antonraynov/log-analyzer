# Log Analyzer

A small Python tool that detects brute-force SSH login attempts in auth logs.

## What it does

- Parses `Failed password` entries from sshd logs
- Counts failed attempts per source IP and per username
- Flags IPs that reach a configurable threshold (default: 5)
- Ignores successful logins

## Usage

    python3 log_analyzer.py sample.log

## Example output

    Suspicious IPs (>= 5 failed attempts):
      [!] 192.168.1.50 - 8 failed attempts

    Most targeted usernames:
      admin - 8
      root - 1

## How it works

A regular expression extracts the username and source IP from each
failed-login line. Two counters track attempts per IP and per user.
IPs at or above `THRESHOLD` are reported.

## Notes

- `sample.log` contains **fictional data** only (private IP ranges).
- Built and tested in a home lab. No real logs or systems are used.

## Roadmap

- Time-window detection (for example, 5 failures within 2 minutes)
- Read the real `/var/log/auth.log` on a Linux VM
- Export results as JSON
