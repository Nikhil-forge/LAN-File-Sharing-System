"""
Basic tests. Run from the project folder with:  python -m pytest -v
"""
import os
import shutil
import socket
import subprocess
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import auth
import protocol as P


# ------------------------------------------------------------ protocol
def test_header_round_trip():
    """A header sent through a socket comes out identical on the other side."""
    a, b = socket.socketpair()
    try:
        P.send_header(a, command="UPLOAD", filename="x.txt", size=12, checksum="ab")
        assert P.recv_header(b) == {"command": "UPLOAD", "filename": "x.txt",
                                    "size": 12, "checksum": "ab"}
    finally:
        a.close()
        b.close()


def test_file_round_trip_with_checksum(tmp_path):
    """A multi-chunk file survives send_file -> recv_file and the hashes match."""
    src = tmp_path / "src.bin"
    src.write_bytes(os.urandom(P.CHUNK_SIZE * 2 + 123))    # 2+ chunks
    dst = tmp_path / "dst.bin"
    a, b = socket.socketpair()
    size = src.stat().st_size
    t = threading.Thread(target=P.send_file, args=(a, str(src), size))
    t.start()
    got = P.recv_file(b, str(dst), size)
    t.join()
    a.close()
    b.close()
    assert dst.read_bytes() == src.read_bytes()
    assert got == P.sha256_file(str(src))


def test_recv_on_closed_socket_raises():
    a, b = socket.socketpair()
    a.close()
    with pytest.raises(P.ProtocolError):
        P.recv_header(b)
    b.close()


# --------------------------------------------------- filename sanitization
@pytest.mark.parametrize("bad, expected", [
    ("../../etc/passwd", "passwd"),
    ("/etc/shadow", "shadow"),
    ("..\\..\\windows\\system.ini", "system.ini"),
    ("C:\\x\\y.txt", "y.txt"),
    ("..", None),
    ("", None),
    ("....", None),
    (".hidden", "hidden"),
    ("we<ird>:na|me?.txt", "we_ird__na_me_.txt"),
    ("data.part", "data.part_"),
    ("CON", "_CON"),
    ("nul.txt", "_nul.txt"),
    (None, None),
])
def test_sanitize_filename(bad, expected):
    assert P.sanitize_filename(bad) == expected


def test_sanitize_never_contains_separators():
    for evil in ["a/../b", "a/b/c", "..\\a", "/abs/path.txt"]:
        out = P.sanitize_filename(evil)
        assert "/" not in out and "\\" not in out and ".." not in out


def test_unique_name(tmp_path):
    d = str(tmp_path)
    assert P.unique_name(d, "a.txt") == "a.txt"
    (tmp_path / "a.txt").write_text("1")
    assert P.unique_name(d, "a.txt") == "a (1).txt"
    (tmp_path / "a (1).txt").write_text("2")
    assert P.unique_name(d, "a.txt") == "a (2).txt"


def test_upload_names_are_reserved_until_release(tmp_path):
    """Concurrent in-progress uploads receive distinct final names."""
    import server
    first = server.reserve_upload_name(str(tmp_path), "upload.txt")
    second = server.reserve_upload_name(str(tmp_path), "upload.txt")
    try:
        assert first == "upload.txt"
        assert second == "upload (1).txt"
        (tmp_path / first).write_bytes(b"committed")
        server.release_upload_name(first)
        third = server.reserve_upload_name(str(tmp_path), "upload.txt")
        assert third == "upload (2).txt"
        server.release_upload_name(third)
    finally:
        server.release_upload_name(first)
        server.release_upload_name(second)


# ---------------------------------------------------- password hashing
def test_hash_is_salted_and_not_plaintext():
    s1, h1 = auth.hash_password("hunter22")
    s2, h2 = auth.hash_password("hunter22")
    assert s1 != s2 and h1 != h2           # random salt -> different hashes
    assert "hunter22" not in h1


def test_verify_password():
    salt, h = auth.hash_password("correct horse")
    assert auth.verify_password("correct horse", salt, h)
    assert not auth.verify_password("wrong horse", salt, h)


def test_user_store(tmp_path):
    path = str(tmp_path / "users.json")
    store = auth.UserStore(path)
    assert store.register("alice", "secret123") == (True, "registered")
    assert store.register("alice", "another1")[0] is False      # duplicate
    assert store.register("x", "secret123")[0] is False         # bad username
    assert store.register("bob", "123")[0] is False             # short password
    assert store.login("alice", "secret123")
    assert not store.login("alice", "nope")
    assert not store.login("ghost", "secret123")
    assert "secret123" not in open(path).read()                  # no plaintext on disk
    assert auth.UserStore(path).login("alice", "secret123")      # persisted


# ----------------------------------- upload-then-download over real TLS
@pytest.fixture
def running_server(tmp_path, monkeypatch):
    """Start the real server (TLS, port chosen by the OS) in a background thread."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl not installed")
    import ssl
    import server

    cert, key = str(tmp_path / "cert.pem"), str(tmp_path / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "1",
                    "-subj", "/CN=test"], check=True, capture_output=True)

    files_dir = tmp_path / "shared_files"
    files_dir.mkdir()
    monkeypatch.setattr(server, "FILES_DIR", str(files_dir))

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    users = auth.UserStore(str(tmp_path / "users.json"))
    meta = server.Metadata(str(tmp_path / "metadata.json"))
    limiter = auth.RateLimiter(max_failures=5, lockout_seconds=60)

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def accept_loop():
        while True:
            try:
                conn, addr = srv.accept()
            except OSError:
                return
            threading.Thread(target=server.handle_client,
                             args=(conn, addr, 5 * 1024 * 1024, ctx, users, meta, limiter),
                             daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    yield port, cert
    srv.close()


def test_upload_then_download_equal(running_server, tmp_path):
    from client import Client
    port, cert = running_server

    original = tmp_path / "original.bin"
    original.write_bytes(os.urandom(P.CHUNK_SIZE * 3 + 77))

    c = Client("127.0.0.1", port, cert)
    assert c.register("alice", "secret123")["status"] == P.OK
    assert c.login("alice", "secret123")["status"] == P.OK
    assert c.upload(str(original))["status"] == P.OK

    names = [f["name"] for f in c.list_files()[1]]
    assert "original.bin" in names

    copy = tmp_path / "copy.bin"
    assert c.download("original.bin", str(copy))["status"] == P.OK
    assert copy.read_bytes() == original.read_bytes()
    c.quit()


def test_commands_rejected_before_login(running_server):
    from client import Client
    port, cert = running_server
    c = Client("127.0.0.1", port, cert)
    assert c.list_files()[0]["status"] == P.AUTH_FAILED
    c.quit()


# ------------------------------------------------ owner-only DELETE (Stage 4a)
def test_owner_only_delete(running_server, tmp_path):
    from client import Client
    port, cert = running_server
    f = tmp_path / "doc.txt"
    f.write_text("hello")

    alice = Client("127.0.0.1", port, cert)
    alice.register("alice", "secret123")
    alice.login("alice", "secret123")
    assert alice.upload(str(f))["status"] == P.OK

    # the listing shows the owner
    listing = {x["name"]: x for x in alice.list_files()[1]}
    assert listing["doc.txt"]["owner"] == "alice"

    bob = Client("127.0.0.1", port, cert)
    bob.register("bob", "secret456")
    bob.login("bob", "secret456")
    assert bob.delete("doc.txt")["status"] == P.FORBIDDEN        # not the owner
    assert bob.delete("ghost.txt")["status"] == P.NOT_FOUND
    # bob can still list and download it
    assert any(x["name"] == "doc.txt" for x in bob.list_files()[1])
    assert bob.download("doc.txt", str(tmp_path / "b.txt"))["status"] == P.OK

    assert alice.delete("doc.txt")["status"] == P.OK              # the owner
    assert not any(x["name"] == "doc.txt" for x in alice.list_files()[1])
    alice.quit()
    bob.quit()


def test_delete_requires_login(running_server):
    from client import Client
    port, cert = running_server
    c = Client("127.0.0.1", port, cert)
    assert c.delete("anything.txt")["status"] == P.AUTH_FAILED
    c.quit()


def test_metadata_persists(tmp_path):
    import server
    path = str(tmp_path / "metadata.json")
    m = server.Metadata(path)
    m.add("a.txt", "alice", 5, "abc")
    rec = server.Metadata(path).get("a.txt")
    assert rec["owner"] == "alice" and rec["size"] == 5 and rec["sha256"] == "abc"
    m.remove("a.txt")
    assert server.Metadata(path).get("a.txt") is None


# ------------------------------------------------- rate limiting (Stage 4b)
class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_rate_limiter_locks_after_5_failures_then_expires():
    clock = FakeClock()
    rl = auth.RateLimiter(max_failures=5, lockout_seconds=60, clock=clock)
    for _ in range(4):
        assert rl.record_failure("1.2.3.4") is False
        assert rl.seconds_locked("1.2.3.4") == 0
    assert rl.record_failure("1.2.3.4") is True          # 5th failure -> locked
    assert rl.seconds_locked("1.2.3.4") == 60
    assert rl.seconds_locked("9.9.9.9") == 0             # other IPs unaffected
    clock.t += 59
    assert rl.seconds_locked("1.2.3.4") == 1             # still locked
    clock.t += 2
    assert rl.seconds_locked("1.2.3.4") == 0             # 60 s passed -> free again


def test_success_resets_failure_count():
    rl = auth.RateLimiter(clock=FakeClock())
    for _ in range(4):
        rl.record_failure("ip")
    rl.record_success("ip")
    for _ in range(4):                                    # would be 8 without the reset
        assert rl.record_failure("ip") is False
    assert rl.seconds_locked("ip") == 0


def test_lockout_over_the_network(running_server):
    from client import Client
    port, cert = running_server
    c = Client("127.0.0.1", port, cert)
    c.register("carol", "secret789")
    for _ in range(4):
        assert c.login("carol", "wrong")["status"] == P.AUTH_FAILED
    assert c.login("carol", "wrong")["status"] == P.RATE_LIMITED       # 5th failure
    # even the CORRECT password is refused during the lockout
    assert c.login("carol", "secret789")["status"] == P.RATE_LIMITED
    c.quit()


# ------------------------------------------------ robustness / CLI parsing
def test_non_object_header_is_rejected():
    import json
    import struct
    a, b = socket.socketpair()
    body = json.dumps([1, 2, 3]).encode()
    a.sendall(struct.pack(">I", len(body)) + body)
    with pytest.raises(P.ProtocolError):
        P.recv_header(b)
    a.close()
    b.close()


def test_parse_command_handles_quotes_and_spaces():
    from client import parse_command
    assert parse_command("list") == ["list"]
    assert parse_command('download "a (1).bin" copy.bin') == ["download", "a (1).bin", "copy.bin"]
    assert parse_command(r"upload C:\Users\me\f.txt") == ["upload", r"C:\Users\me\f.txt"]
    assert parse_command("   ") == []


def test_duplicate_name_can_be_downloaded(running_server, tmp_path):
    """The (1) name created for duplicates must be downloadable and deletable."""
    from client import Client
    port, cert = running_server
    f = tmp_path / "a.txt"
    f.write_text("same")
    c = Client("127.0.0.1", port, cert)
    c.register("dave", "secret123")
    c.login("dave", "secret123")
    assert c.upload(str(f))["filename"] == "a.txt"
    assert c.upload(str(f))["filename"] == "a (1).txt"
    assert c.download("a (1).txt", str(tmp_path / "out.txt"))["status"] == P.OK
    assert (tmp_path / "out.txt").read_text() == "same"
    assert c.delete("a (1).txt")["status"] == P.OK
    c.quit()


def test_empty_file_round_trip(running_server, tmp_path):
    from client import Client
    port, cert = running_server
    f = tmp_path / "empty.txt"
    f.write_bytes(b"")
    c = Client("127.0.0.1", port, cert)
    c.register("erin", "secret123")
    c.login("erin", "secret123")
    assert c.upload(str(f))["status"] == P.OK
    assert c.download("empty.txt", str(tmp_path / "e2.txt"))["status"] == P.OK
    assert (tmp_path / "e2.txt").read_bytes() == b""
    c.quit()


def test_too_large_upload_rejected(running_server, tmp_path):
    from client import Client
    port, cert = running_server                  # fixture limit is 5 MB
    big = tmp_path / "big.bin"
    big.write_bytes(b"\0" * (6 * 1024 * 1024))
    c = Client("127.0.0.1", port, cert)
    c.register("frank", "secret123")
    c.login("frank", "secret123")
    assert c.upload(str(big))["status"] == P.TOO_LARGE
    assert not any(x["name"] == "big.bin" for x in c.list_files()[1])
    c.quit()
