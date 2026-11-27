"""
client.py - Stage 2: interactive CLI client (TLS, login, checksums).

Run:  python client.py 192.168.1.10 5000 [--cert certs/cert.pem]
Copy the server's certs/cert.pem (NOT key.pem) to the client machine first.
Commands:  list | upload <path> | download <name> [save_as] | delete <name> | quit
Use "double quotes" around names with spaces, e.g.  download "a (1).bin"
"""
import getpass
import json
import os
import re
import socket
import ssl
import sys

import protocol as P

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CERT = os.path.join(BASE_DIR, "certs", "cert.pem")


def show_progress(label):
    """Return a callback that prints 'label: 42%' on one line."""
    def cb(done, total):
        pct = 100 if total == 0 else done * 100 // total
        print("\r%s: %3d%%" % (label, pct), end="", flush=True)
        if done >= total:
            print()
    return cb


def parse_command(line):
    """Split a command line into words; "double quoted text" stays together.
    download "a (1).bin" copy.bin  ->  ['download', 'a (1).bin', 'copy.bin']"""
    return [q or w for q, w in re.findall(r'"([^"]*)"|(\S+)', line)]


def make_ssl_context(cert_path):
    """Trust ONLY the server's own certificate (certificate pinning).
    check_hostname is off because we connect by LAN IP, but the connection
    is still rejected unless the server presents exactly this certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cert_path)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class Client:
    def __init__(self, host, port, cert_path=DEFAULT_CERT):
        raw = socket.create_connection((host, port), timeout=10)
        self.sock = make_ssl_context(cert_path).wrap_socket(raw)
        self.sock.settimeout(60)

    # --- accounts
    def register(self, username, password):
        P.send_header(self.sock, command="REGISTER",
                      username=username, password=password)
        return P.recv_header(self.sock)

    def login(self, username, password):
        P.send_header(self.sock, command="LOGIN",
                      username=username, password=password)
        return P.recv_header(self.sock)

    # --- files
    def list_files(self):
        P.send_header(self.sock, command="LIST")
        hdr = P.recv_header(self.sock)
        if hdr["status"] != P.OK:
            return hdr, []
        return hdr, json.loads(P.recv_bytes(self.sock, hdr["size"]))

    def upload(self, path, progress=None):
        size = os.path.getsize(path)
        checksum = P.sha256_file(path)
        P.send_header(self.sock, command="UPLOAD",
                      filename=os.path.basename(path), size=size,
                      checksum=checksum)
        hdr = P.recv_header(self.sock)          # server: ready? or error
        if hdr["status"] != P.OK:
            return hdr
        P.send_file(self.sock, path, size, progress)
        return P.recv_header(self.sock)         # server: verified result

    def download(self, name, dest, progress=None):
        P.send_header(self.sock, command="DOWNLOAD", filename=name)
        hdr = P.recv_header(self.sock)
        if hdr["status"] != P.OK:
            return hdr
        try:
            got = P.recv_file(self.sock, dest, hdr["size"], progress)
        except Exception:
            if os.path.exists(dest):
                os.remove(dest)                  # don't leave a partial file
            raise
        if got != hdr["checksum"]:
            os.remove(dest)                      # never keep a corrupted file
            return {"status": P.ERROR, "message": "checksum mismatch, file discarded"}
        return {"status": P.OK,
                "message": "saved to %s (checksum verified)" % dest}

    def delete(self, name):
        P.send_header(self.sock, command="DELETE", filename=name)
        return P.recv_header(self.sock)

    def quit(self):
        try:
            P.send_header(self.sock, command="QUIT")
            P.recv_header(self.sock)
        except Exception:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def authenticate(c):
    """Ask the user to register or log in. Returns True when logged in."""
    while True:
        choice = input("[l]ogin, [r]egister or [q]uit? ").strip().lower()
        if choice == "q":
            return False
        if choice not in ("l", "r"):
            continue
        user = input("Username: ").strip()
        pw = getpass.getpass("Password: ")
        if choice == "r":
            r = c.register(user, pw)
            print(r["status"], r.get("message", ""))
        else:
            r = c.login(user, pw)
            print(r["status"], r.get("message", ""))
            if r["status"] == P.OK:
                return True


def main():
    args = [a for a in sys.argv[1:]]
    cert = DEFAULT_CERT
    if "--cert" in args:
        i = args.index("--cert")
        cert = args[i + 1]
        del args[i:i + 2]
    if len(args) != 2:
        print("usage: python client.py <server_ip> <port> [--cert path/to/cert.pem]")
        return
    try:
        c = Client(args[0], int(args[1]), cert)
    except (OSError, ssl.SSLError) as e:
        print("cannot connect securely:", e)
        return
    try:
        if not authenticate(c):
            return
        print("Commands: list | upload <path> | download <name> [save_as] | delete <name> | quit")
        while True:
            parts = parse_command(input("> "))
            if not parts:
                continue
            cmd = parts[0].lower()
            if cmd == "list":
                hdr, files = c.list_files()
                if hdr["status"] != P.OK:
                    print(hdr["status"], hdr.get("message", ""))
                elif not files:
                    print("(no files)")
                for f in files:
                    print("%-30s %10d bytes  %-12s %s" % (
                        f["name"], f["size"], f.get("owner", ""), f.get("uploaded", "")))
            elif cmd == "upload" and len(parts) >= 2:
                path = " ".join(parts[1:])
                if not os.path.isfile(path):
                    print("no such local file")
                    continue
                r = c.upload(path, show_progress("Uploading"))
                print(r["status"], r.get("message", ""))
            elif cmd == "download" and len(parts) >= 2:
                name = parts[1]          # use "quotes" if the name has spaces
                dest = parts[2] if len(parts) > 2 else (P.sanitize_filename(name) or "download.bin")
                r = c.download(name, dest, show_progress("Downloading"))
                print(r["status"], r.get("message", ""))
            elif cmd == "delete" and len(parts) >= 2:
                r = c.delete(" ".join(parts[1:]))
                print(r["status"], r.get("message", ""))
            elif cmd in ("quit", "exit"):
                break
            else:
                print("unknown command")
    except (P.ProtocolError, OSError) as e:
        print("connection problem:", e)
    except (EOFError, KeyboardInterrupt):
        print()
    finally:
        c.quit()


if __name__ == "__main__":
    main()
