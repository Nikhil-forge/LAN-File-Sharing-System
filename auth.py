"""
auth.py - user accounts with salted PBKDF2 password hashes.

users.json looks like:
  {"alice": {"salt": "<hex>", "hash": "<hex>", "iterations": 200000}}
Plaintext passwords are never stored and never logged.
"""
import hashlib
import hmac
import json
import math
import os
import re
import threading
import time

ITERATIONS = 200_000
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
MIN_PASSWORD_LEN = 6


def hash_password(password, salt=None, iterations=ITERATIONS):
    """Return (salt_hex, hash_hex). A fresh random 16-byte salt is made
    if none is given, so two users with the same password get different hashes."""
    salt_bytes = os.urandom(16) if salt is None else bytes.fromhex(salt)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 salt_bytes, iterations)
    return salt_bytes.hex(), digest.hex()


def verify_password(password, salt_hex, hash_hex, iterations=ITERATIONS):
    """Recompute the hash and compare in constant time."""
    _, new_hash = hash_password(password, salt_hex, iterations)
    return hmac.compare_digest(new_hash, hash_hex)


class UserStore:
    """Thread-safe wrapper around users.json."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.users = {}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                self.users = json.load(f)

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.users, f, indent=2)
        os.replace(tmp, self.path)     # atomic: never leaves a half-written file

    def register(self, username, password):
        """Return (ok, message)."""
        if not isinstance(username, str) or not USERNAME_RE.match(username):
            return False, "username must be 3-20 letters, digits or _"
        if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
            return False, "password must be at least %d characters" % MIN_PASSWORD_LEN
        salt, digest = hash_password(password)
        with self.lock:
            if username in self.users:
                return False, "username already taken"
            self.users[username] = {"salt": salt, "hash": digest,
                                    "iterations": ITERATIONS}
            self._save()
        return True, "registered"

    def login(self, username, password):
        """Return True if the username/password pair is correct."""
        if not isinstance(username, str) or not isinstance(password, str):
            return False
        with self.lock:
            rec = self.users.get(username)
        if rec is None:
            # Do a dummy hash so unknown users take the same time as wrong passwords
            hash_password(password)
            return False
        return verify_password(password, rec["salt"], rec["hash"], rec["iterations"])


class RateLimiter:
    """Locks an IP address out for `lockout_seconds` after `max_failures`
    failed logins in a row. A successful login resets the counter.
    `clock` can be replaced in tests so we do not have to wait 60 real seconds."""

    def __init__(self, max_failures=5, lockout_seconds=60, clock=time.monotonic):
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.failures = {}        # ip -> consecutive failed logins
        self.locked_until = {}    # ip -> time when the lockout ends

    def seconds_locked(self, ip):
        """0 if the IP may try to log in, else seconds left in its lockout."""
        with self.lock:
            until = self.locked_until.get(ip)
            if until is None:
                return 0
            remaining = until - self.clock()
            if remaining <= 0:                 # lockout over: forget it
                del self.locked_until[ip]
                return 0
            return math.ceil(remaining)

    def record_failure(self, ip):
        """Count a failed login. Returns True if this failure started a lockout."""
        with self.lock:
            self.failures[ip] = self.failures.get(ip, 0) + 1
            if self.failures[ip] >= self.max_failures:
                self.failures[ip] = 0
                self.locked_until[ip] = self.clock() + self.lockout_seconds
                return True
            return False

    def record_success(self, ip):
        with self.lock:
            self.failures.pop(ip, None)
