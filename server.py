"""
server.py - Stage 4: multi-client file server with login, TLS, checksums,
filename sanitization, file ownership (owner-only DELETE) and login rate limiting.

Run:  python server.py --port 5000 --max-size 100
(--max-size is in megabytes; certs must exist, see the openssl command below)

Generate the self-signed certificate once:
  openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem \
      -out certs/cert.pem -days 365 -subj "/CN=lan-share"
"""
import argparse
import json
import logging
import os
import socket
import ssl
import threading
import time
import uuid

import auth
import protocol as P

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FILES_DIR = os.path.join(BASE_DIR, "shared_files")
USERS_FILE = os.path.join(BASE_DIR, "users.json")
METADATA_FILE = os.path.join(BASE_DIR, "metadata.json")
CLIENT_TIMEOUT = 60  # seconds of silence before we drop a client

log = logging.getLogger("server")
name_lock = threading.Lock()     # makes "pick a free filename" atomic between threads
reserved_names = set()           # final names reserved by uploads not yet committed


def reserve_upload_name(directory, requested):
    """Atomically reserve an available final filename for an upload."""
    with name_lock:
        stem, ext = os.path.splitext(requested)
        index = 0
        while True:
            candidate = requested if index == 0 else "%s (%d)%s" % (stem, index, ext)
            if (not os.path.exists(os.path.join(directory, candidate))
                    and candidate not in reserved_names):
                reserved_names.add(candidate)
                return candidate
            index += 1


def release_upload_name(name):
    """Release a reservation after the upload commits or fails."""
    with name_lock:
        reserved_names.discard(name)


def setup_logging():
    """Timestamped log to both server.log and the console."""
    fmt = logging.Formatter("%(asctime)s [%(threadName)s] %(message)s")
    log.setLevel(logging.INFO)
    for handler in (logging.FileHandler(os.path.join(BASE_DIR, "server.log")),
                    logging.StreamHandler()):
        handler.setFormatter(fmt)
        log.addHandler(handler)


class Metadata:
    """metadata.json: filename -> {owner, size, sha256, uploaded}. Thread-safe."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.data = {}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                self.data = json.load(f)

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2)
        os.replace(tmp, self.path)

    def add(self, name, owner, size, sha256):
        with self.lock:
            self.data[name] = {"owner": owner, "size": size, "sha256": sha256,
                               "uploaded": time.strftime("%Y-%m-%d %H:%M:%S")}
            self._save()

    def get(self, name):
        with self.lock:
            return self.data.get(name)

    def remove(self, name):
        with self.lock:
            if self.data.pop(name, None) is not None:
                self._save()


# ---------------------------------------------------------------- commands
def handle_register(conn, hdr, users, who):
    ok, msg = users.register(hdr.get("username"), hdr.get("password"))
    P.send_header(conn, status=P.OK if ok else P.ERROR, message=msg)
    log.info("%s REGISTER user=%r -> %s", who, hdr.get("username"),
             "ok" if ok else msg)          # never log the password


def handle_login(conn, hdr, users, limiter, ip, who):
    """Returns the username if login succeeded, else None."""
    username = hdr.get("username")

    # 1. Is this IP currently locked out? Then don't even check the password.
    wait = limiter.seconds_locked(ip)
    if wait:
        P.send_header(conn, status=P.RATE_LIMITED,
                      message="too many failed logins, try again in %d s" % wait)
        log.info("%s LOGIN blocked (locked out, %d s left)", who, wait)
        return None

    # 2. Normal check
    if users.login(username, hdr.get("password")):
        limiter.record_success(ip)
        P.send_header(conn, status=P.OK, message="welcome %s" % username)
        log.info("%s LOGIN success user=%r", who, username)
        return username

    # 3. Failure: count it; the 5th in a row starts a 60-second lockout
    locked = limiter.record_failure(ip)
    log.info("%s LOGIN failed user=%r%s", who, username,
             " -> IP LOCKED OUT" if locked else "")
    if locked:
        P.send_header(conn, status=P.RATE_LIMITED,
                      message="too many failed logins, locked for %d s"
                              % limiter.lockout_seconds)
    else:
        P.send_header(conn, status=P.AUTH_FAILED,
                      message="wrong username or password")
    return None


def handle_list(conn, meta):
    files = []
    for name in sorted(os.listdir(FILES_DIR)):
        path = os.path.join(FILES_DIR, name)
        if (os.path.isfile(path) and not name.endswith(".part")
                and not name.startswith(".")):          # hide dotfiles
            rec = meta.get(name) or {}
            files.append({"name": name,
                          "size": os.path.getsize(path),
                          "owner": rec.get("owner", "unknown"),
                          "uploaded": rec.get("uploaded", "")})
    body = json.dumps(files).encode("utf-8")
    P.send_header(conn, status=P.OK, size=len(body))
    P.send_bytes(conn, body)


def handle_upload(conn, hdr, max_size, username, meta, who):
    name = P.sanitize_filename(hdr.get("filename"))
    size = hdr.get("size")
    checksum = hdr.get("checksum")
    if (name is None or not isinstance(size, int) or size < 0
            or not isinstance(checksum, str)):
        P.send_header(conn, status=P.ERROR, message="bad filename, size or checksum")
        return
    if size > max_size:
        P.send_header(conn, status=P.TOO_LARGE,
                      message="max size is %d bytes" % max_size)
        log.info("%s UPLOAD rejected (too large) %s", who, name)
        return

    # Reserve the final name in memory, but keep the in-progress bytes in a
    # hidden temporary file. This prevents clients from listing/downloading an
    # empty placeholder while another client is still uploading.
    name = reserve_upload_name(FILES_DIR, name)
    dest = os.path.join(FILES_DIR, name)
    tmp = os.path.join(FILES_DIR, ".upload-" + uuid.uuid4().hex + ".part")

    try:
        P.send_header(conn, status=P.OK, message="ready")  # handshake: send bytes now
        got = P.recv_file(conn, tmp, size)
        if got != checksum.lower():
            os.remove(tmp)
            P.send_header(conn, status=P.ERROR, message="checksum mismatch")
            log.info("%s UPLOAD %s FAILED checksum", who, name)
            return
        os.replace(tmp, dest)
    except Exception:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    finally:
        release_upload_name(name)
    meta.add(name, username, size, got)      # record who owns it
    P.send_header(conn, status=P.OK, filename=name, checksum=got,
                  message="uploaded as %s (checksum verified)" % name)
    log.info("%s UPLOAD %s (%d bytes) sha256=%s", who, name, size, got[:12])


def handle_download(conn, hdr, who):
    name = P.sanitize_filename(hdr.get("filename"))
    path = os.path.join(FILES_DIR, name) if name else None
    if not path or not os.path.isfile(path):
        P.send_header(conn, status=P.NOT_FOUND, message="no such file")
        return
    size = os.path.getsize(path)
    checksum = P.sha256_file(path)
    P.send_header(conn, status=P.OK, filename=name, size=size, checksum=checksum)
    P.send_file(conn, path, size)
    log.info("%s DOWNLOAD %s (%d bytes)", who, name, size)


def handle_delete(conn, hdr, username, meta, who):
    """Only the owner may delete. Files with no owner record can't be deleted."""
    name = P.sanitize_filename(hdr.get("filename"))
    path = os.path.join(FILES_DIR, name) if name else None
    if not path or not os.path.isfile(path):
        P.send_header(conn, status=P.NOT_FOUND, message="no such file")
        return
    rec = meta.get(name)
    if rec is None or rec["owner"] != username:
        P.send_header(conn, status=P.FORBIDDEN,
                      message="only the owner can delete this file")
        log.info("%s DELETE %s FORBIDDEN (owner=%s)", who, name,
                 rec["owner"] if rec else "unknown")
        return
    os.remove(path)
    meta.remove(name)
    P.send_header(conn, status=P.OK, message="deleted %s" % name)
    log.info("%s DELETE %s", who, name)


# ----------------------------------------------------------- per-client loop
def handle_client(raw_conn, addr, max_size, ctx, users, meta, limiter):
    """Runs in its own thread: one thread per connected client."""
    who = "%s:%d" % addr
    ip = addr[0]
    log.info("%s connected", who)
    raw_conn.settimeout(CLIENT_TIMEOUT)
    conn = raw_conn
    username = None                      # None means "not logged in yet"
    try:
        conn = ctx.wrap_socket(raw_conn, server_side=True)   # TLS handshake
        while True:
            hdr = P.recv_header(conn)
            cmd = str(hdr.get("command", "")).upper()

            # --- before login: ONLY REGISTER and LOGIN are accepted
            if username is None:
                if cmd == "REGISTER":
                    handle_register(conn, hdr, users, who)
                elif cmd == "LOGIN":
                    username = handle_login(conn, hdr, users, limiter, ip, who)
                else:
                    P.send_header(conn, status=P.AUTH_FAILED,
                                  message="please LOGIN first")
                    log.info("%s rejected %r (not authenticated)", who, cmd)
                continue

            # --- after login
            tag = "%s(%s)" % (who, username)
            if cmd == "LIST":
                handle_list(conn, meta)
            elif cmd == "UPLOAD":
                handle_upload(conn, hdr, max_size, username, meta, tag)
            elif cmd == "DOWNLOAD":
                handle_download(conn, hdr, tag)
            elif cmd == "DELETE":
                handle_delete(conn, hdr, username, meta, tag)
            elif cmd == "QUIT":
                P.send_header(conn, status=P.OK, message="bye")
                break
            else:
                P.send_header(conn, status=P.ERROR, message="unknown command")
    except (P.ProtocolError, socket.timeout, ConnectionError, OSError) as e:
        # ssl.SSLError is a subclass of OSError, so TLS failures land here too
        log.info("%s dropped: %s", who, e)
    finally:
        try:
            conn.close()
        except OSError:
            pass
        log.info("%s disconnected", who)


def main():
    ap = argparse.ArgumentParser(description="LAN file sharing server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--max-size", type=int, default=100,
                    help="max upload size in MB (default 100)")
    ap.add_argument("--cert", default=os.path.join(BASE_DIR, "certs", "cert.pem"))
    ap.add_argument("--key", default=os.path.join(BASE_DIR, "certs", "key.pem"))
    args = ap.parse_args()

    os.makedirs(FILES_DIR, exist_ok=True)
    setup_logging()
    max_size = args.max_size * 1024 * 1024

    # TLS context: server side, modern protocol versions only
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(args.cert, args.key)
    except (FileNotFoundError, ssl.SSLError) as e:
        print("Cannot load certificate/key (%s). Generate them with:\n"
              '  openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem '
              '-out certs/cert.pem -days 365 -subj "/CN=lan-share"' % e)
        return

    users = auth.UserStore(USERS_FILE)
    meta = Metadata(METADATA_FILE)
    limiter = auth.RateLimiter(max_failures=5, lockout_seconds=60)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(20)
    log.info("listening (TLS) on %s:%d (max upload %d MB)",
             args.host, args.port, args.max_size)
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=handle_client,
                             args=(conn, addr, max_size, ctx, users, meta, limiter),
                             daemon=True).start()
    except KeyboardInterrupt:
        log.info("server stopped")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
