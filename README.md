# LAN File Sharing System

A client-server app for sharing files on a local network over an encrypted (TLS) connection.
Users register and log in, then list, upload, download and (their own) delete files, from a command-line or a Tkinter GUI client.
Python 3.10+, standard library only (pytest is needed only for the tests).

## Files

| File | Purpose |
|---|---|
| `server.py` | Multi-client server, one thread per client, logs to `server.log` |
| `client.py` | Interactive command-line client (its `Client` class is also used by the GUI) |
| `gui_client.py` | Tkinter GUI client |
| `protocol.py` | Shared message helpers, chunked transfer, checksums, filename sanitization |
| `auth.py` | Registration, login, salted PBKDF2 password hashes, failed-login rate limiter |
| `certs/` | `cert.pem` (public) and `key.pem` (private, server only) |
| `shared_files/` | Where uploaded files are stored |
| `users.json` | Accounts (salt + hash only, created automatically) |
| `metadata.json` | File ownership: filename -> owner, size, SHA-256, upload time (created automatically) |
| `tests/test_basic.py` | pytest tests |

The `.gitignore` file excludes generated Python files, server account data, logs,
uploads and the server's private key from future Git commits. It does not remove
those files from an existing folder or archive.

## Setup

1. Install Python 3.10 or newer. Check with `python --version`. The application
   uses only the Python standard library; install `pytest` separately to run tests.
2. Generate the self-signed certificate once, on the server machine. This needs `openssl`
   (included with Git for Windows, Linux and macOS):

   ```bash
   openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=lan-share"
   ```

3. Copy **only `cert.pem`** to each client machine. Never share `key.pem`; it lets its
   holder impersonate the server. The project folder may contain a development key,
   so exclude `certs/key.pem` when making a submission archive and generate a fresh
   key pair on the demonstration server. The client trusts only the configured certificate.

## How to run

Server (find its IP with `ipconfig` on Windows or `ip a` / `ifconfig` on Linux/macOS):

Run these commands from the project directory:

```bash
python server.py --port 5000 --max-size 100     # max upload in MB
```

Client (on any machine on the same network):

Run these commands from the project directory:

```bash
python client.py 192.168.1.10 5000
python client.py 192.168.1.10 5000 --cert path/to/cert.pem    # cert somewhere else
```

At the prompt choose `r` to register, then `l` to log in. Commands:

```
list
upload <path>
download <name> [save_as]
delete <name>
quit
```

Put "double quotes" around any name containing spaces, for example `download "a (1).bin"`
(duplicate uploads are stored as `name (1).ext`, so this matters).

Downloads land in the folder you started the client from, unless you give `save_as`.
`list` shows each file's owner and upload time. Anyone logged in can list and download,
but `delete` only works on files you uploaded (otherwise you get `FORBIDDEN`).
Files with no owner record (for example copied into `shared_files/` by hand) cannot be deleted through the app.

### GUI client

Run this command from the project directory:

```bash
python gui_client.py
```

Fill in the server IP, port and certificate path, then Register (once) and Login.
The main window has a file table (name, size, owner, date), Upload / Download / Delete / Refresh
buttons, a progress bar and a status bar. Tkinter ships with Python on Windows and macOS.
On Debian/Ubuntu install it with `sudo apt install python3-tk`.

### Failed-login lockout

After 5 wrong passwords in a row from the same IP address, that IP is locked out for 60 seconds.
During the lockout every login attempt returns `RATE_LIMITED`, even with the correct password.
A successful login resets the counter. Restarting the server clears all lockouts.

## How to test

Run these commands from the project directory:

```bash
pip install pytest
python -m pytest -v
```

The tests cover the message round-trip, filename sanitization, password hashing,
an upload-then-download equality check over a real TLS connection, owner-only delete,
and the login lockout (using a fake clock, so no 60-second waits).
The GUI is not unit-tested; try it by hand.

## Firewall and Wi-Fi tips

- **Same network:** both computers must be on the same Wi-Fi or LAN. Guest or "client isolation"
  Wi-Fi often blocks device-to-device traffic. A phone hotspot or a home router works well.
- **Windows firewall:** the first time the server runs, allow Python on *Private networks*.
  If it was blocked, add an inbound rule for TCP port 5000 (or your chosen port).
- **Linux:** `sudo ufw allow 5000/tcp` if ufw is on.
- **Check first:** from the client machine, `ping <server-ip>`. If ping fails, fix the network
  before blaming the code.
- **Wrong IP:** use the server's address on the shared network (usually `192.168.x.x` or `10.x.x.x`),
  not `127.0.0.1`, which only means "this same computer".
- **Certificate errors:** the client's `cert.pem` must be the same file the server generated.
  If you regenerate the certificate, copy the new `cert.pem` to the clients again.
- **Locked out while testing:** wait 60 seconds or restart the server.
- **Port in use:** pick another with `--port 5001`.

---

# Viva cheat sheet (9 questions)

**1. Why does your protocol use a length prefix?**
TCP is a byte stream with no message boundaries, so a receiver cannot tell where one message ends.
Each message starts with a 4-byte length, then a JSON header of that size, then optionally the raw
file bytes whose size is in the header. The receiver reads exactly that many bytes each time.

**2. How do you handle many clients, and large files?**
The server accepts connections in a loop and starts one thread per client, so clients do not block each other.
Files are sent and received in 64 KB chunks and written straight to disk, so memory use stays small
even for big files.

**3. How are passwords protected?**
They are never stored or logged in plaintext. Each user gets a random 16-byte salt, and the password
is run through PBKDF2-HMAC-SHA256 with 200,000 iterations. `users.json` holds only salt and hash. Login re-hashes
the typed password and compares in constant time. The salt means identical passwords give different hashes,
and the iterations make guessing slow.

**4. How is the connection secured?**
The `ssl` module wraps every socket in TLS using a self-signed certificate, so passwords and files are
encrypted on the wire. The client is given the server's `cert.pem` and trusts only that certificate (certificate
pinning), so a fake server is refused. A self-signed certificate is fine on a private LAN because we
distribute the certificate ourselves instead of relying on a public authority.

**5. How do you know a file was not corrupted or tampered with?**
The sender computes a SHA-256 checksum and puts it in the header. The receiver hashes the bytes as they arrive
and compares. On a mismatch the file is deleted and an `ERROR` is returned. This runs on every upload and
every download.

**6. How do you stop path traversal and duplicate-name problems?**
Every filename from a client is sanitized: any directory part is dropped, so `../../etc/passwd` becomes `passwd`,
odd characters are replaced and leading dots are removed. The server also refuses every command except
LOGIN and REGISTER until the user is authenticated. If a name already exists, the new file is saved as
`name (1).ext`, so nothing is overwritten.

**7. How does a file get an owner, and who may delete it?**
When an upload succeeds, the server records the filename, the uploader's username, size, SHA-256 and time in
`metadata.json`. On `DELETE` it compares the logged-in username with the stored owner. Only a match deletes the
file and its record. Anyone else gets the `FORBIDDEN` status. The check is on the server, so a modified client cannot bypass it.

**8. How do you stop password guessing?**
The server counts consecutive failed logins per IP address. The 5th failure starts a 60-second lockout, and during
it every login attempt gets `RATE_LIMITED` without the password even being checked. A successful login resets the
count. The limiter is protected by a lock because many client threads share it. Limits: someone behind a shared IP
(NAT) shares one counter, and restarting the server clears lockouts.

**9. How does the GUI avoid freezing, and what does it share with the CLI?**
The GUI imports the CLI's `Client` class, so the protocol, TLS and checksum code exist only once. Every network call runs in
a background thread. Tkinter is not thread-safe, so the thread never touches widgets. It puts progress and results into a
queue, and the main thread reads the queue every 100 ms and updates the progress bar and status bar. Buttons are disabled
while an operation runs, because all operations share one socket.
