"""
protocol.py - shared message helpers used by BOTH server and client.

Wire format of one message:
    [4-byte big-endian length N][N bytes of JSON header][optional raw payload]

The header may say "size": S. If so, exactly S raw bytes follow the header.
Files are sent in 64 KB chunks so we never load a whole file into memory.
"""
import hashlib
import json
import os
import re
import struct

CHUNK_SIZE = 64 * 1024          # 64 KB per chunk
MAX_HEADER_SIZE = 1024 * 1024   # refuse absurd headers (1 MB)

# Status codes (RATE_LIMITED is used from Stage 4; defined now for completeness)
OK = "OK"
AUTH_FAILED = "AUTH_FAILED"
NOT_FOUND = "NOT_FOUND"
FORBIDDEN = "FORBIDDEN"
TOO_LARGE = "TOO_LARGE"
RATE_LIMITED = "RATE_LIMITED"
ERROR = "ERROR"


class ProtocolError(Exception):
    """Raised when the peer sends something malformed or closes early."""


def recv_exact(sock, n):
    """Read exactly n bytes from the socket (TCP may return fewer per recv)."""
    buf = bytearray()
    while len(buf) < n:
        part = sock.recv(n - len(buf))
        if not part:
            raise ProtocolError("connection closed")
        buf.extend(part)
    return bytes(buf)


def send_header(sock, **fields):
    """Send a JSON header with a 4-byte length prefix.
    Example: send_header(sock, command="LIST")"""
    data = json.dumps(fields).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_header(sock):
    """Receive one JSON header and return it as a dict."""
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length == 0 or length > MAX_HEADER_SIZE:
        raise ProtocolError("bad header length: %d" % length)
    try:
        hdr = json.loads(recv_exact(sock, length).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProtocolError("header is not valid JSON")
    if not isinstance(hdr, dict):            # e.g. a bare list or number
        raise ProtocolError("header must be a JSON object")
    return hdr


def send_bytes(sock, data):
    """Send a small in-memory payload (e.g. the file listing)."""
    sock.sendall(data)


def recv_bytes(sock, size):
    """Receive a small in-memory payload of known size."""
    return recv_exact(sock, size)


def sha256_file(path):
    """SHA-256 of a file, read in 64 KB chunks (never the whole file at once)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def send_file(sock, path, size, progress=None):
    """Stream a file from disk to the socket in 64 KB chunks.
    progress(done, total) is called after each chunk if given."""
    sent = 0
    with open(path, "rb") as f:
        while sent < size:
            chunk = f.read(min(CHUNK_SIZE, size - sent))
            if not chunk:
                raise ProtocolError("file shrank while sending")
            sock.sendall(chunk)
            sent += len(chunk)
            if progress:
                progress(sent, size)


def recv_file(sock, dest_path, size, progress=None):
    """Stream `size` bytes from the socket into dest_path in 64 KB chunks.
    Returns the SHA-256 hex digest of what was received (computed on the fly),
    so the caller can compare it with the checksum the sender announced."""
    got = 0
    h = hashlib.sha256()
    with open(dest_path, "wb") as f:
        while got < size:
            chunk = sock.recv(min(CHUNK_SIZE, size - got))
            if not chunk:
                raise ProtocolError("connection closed mid-transfer")
            f.write(chunk)
            h.update(chunk)
            got += len(chunk)
            if progress:
                progress(got, size)
    return h.hexdigest()


# ------------------------------------------------------- filename handling
MAX_NAME_LEN = 150
_BAD_CHARS = re.compile(r"[^A-Za-z0-9._ ()\-]")
# Names Windows refuses to use as files (CON, NUL, COM1, ...)
_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL"} | \
    {"COM%d" % i for i in range(1, 10)} | {"LPT%d" % i for i in range(1, 10)}


def sanitize_filename(name):
    """Turn an untrusted filename into a safe plain filename, or None.
    - drops any directory part, so '../x', '/etc/passwd', 'C:\\x' become 'x', 'passwd', 'x'
    - replaces odd characters (control chars, ':' etc.) with '_'
    - strips leading dots/spaces (no hidden files, no '..')
    """
    if not isinstance(name, str):
        return None
    name = name.replace("\\", "/").split("/")[-1]
    name = _BAD_CHARS.sub("_", name).strip(" .")
    name = name.lstrip(".")
    if len(name) > MAX_NAME_LEN:
        stem, ext = os.path.splitext(name)
        name = stem[:MAX_NAME_LEN - len(ext)] + ext
    if name.lower().endswith(".part"):      # reserved for our temp files
        name += "_"
    if name.split(".")[0].upper() in _WIN_RESERVED:
        name = "_" + name
    return name or None


def unique_name(directory, name):
    """If 'name' already exists in directory, return 'name (1).ext', 'name (2).ext', ..."""
    if not os.path.exists(os.path.join(directory, name)):
        return name
    stem, ext = os.path.splitext(name)
    i = 1
    while os.path.exists(os.path.join(directory, "%s (%d)%s" % (stem, i, ext))):
        i += 1
    return "%s (%d)%s" % (stem, i, ext)
