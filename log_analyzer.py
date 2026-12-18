import re
import sys
from collections import Counter

THRESHOLD = 5
PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)

def analyze(path):
    ips = Counter()
    users = Counter()
    with open(path) as f:
        for line in f:
            match = PATTERN.search(line)
            if match:
                users[match.group(1)] += 1
                ips[match.group(2)] += 1
    return ips, users

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 log_analyzer.py <logfile>")
        sys.exit(1)

    ips, users = analyze(sys.argv[1])

    print("Suspicious IPs (>= {} failed attempts):".format(THRESHOLD))
    for ip, count in ips.most_common():
        if count >= THRESHOLD:
            print(f"  [!] {ip} - {count} failed attempts")

    print("\nMost targeted usernames:")
    for user, count in users.most_common(3):
        print(f"  {user} - {count}")

if __name__ == "__main__":
    main()
