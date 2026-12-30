#!/usr/bin/python3
# End-to-end integration test for the full backup system.
#
# 1. Builds the project in release mode.
# 2. Spins up a temporary mbackupd server on 127.0.0.1:31782 with a temp data dir.
# 3. Creates test files — small files, a large file (50 MB), a symlink to a
#    non-existent target, and duplicates (to test deduplication).
# 4. Runs backup #1, then validates and restores it, checking every file's
#    content and the symlink.
# 5. Modifies the file tree (adds one file, deletes two), runs backup #2,
#    deletes root #1, prunes unreferenced chunks, and validates the store is
#    still intact.
# 6. Restores backup #2 and verifies the file changes are reflected correctly.
# 7. Recreates a deleted file and runs backup #3, then restores and checks it —
#    specifically testing that cache invalidation works correctly (a file deleted
#    and then re-created with the same content must be re-uploaded, not skipped).
# 8. Erases rows and a folder from old roots with the commands for rewriting
#    them, checking access control, undo and that prune removes the old data.
#    Then backs up while pruning, checking that no broken root is stored.
# 9. Prunes everything with --age 0 (deletes all roots and chunks), terminates
#    the server, then asserts that the remaining on-disk data is under 1 MB.
# 10. Cleans up the temp directory in a finally block regardless of failures.
import base64
import http.client
import http.server
import json
import subprocess
import sys
import tempfile
import shutil
import os
import sqlite3
import threading
import urllib.error
import urllib.request


def run_client_capture(args):
    """Run a client command, echo its output, and return it for assertions."""
    res = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
    out = res.stdout.decode(errors="replace")
    print(out.removesuffix("\n"), flush=True)
    return out


def expect_failure(args, message, **kwargs):
    """Run a command which must fail, mentioning `message`."""
    res = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    out = res.stdout.decode(errors="replace")
    print(out.removesuffix("\n"), flush=True)
    if res.returncode == 0 or message not in out:
        raise Exception(f"Expected {args} to fail with {message!r}")


def http_status(method, path, user, password, body=None, token=None):
    """Send a request to the server, and return the status and body."""
    request = urllib.request.Request("http://localhost:31782" + path, data=body, method=method)
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    request.add_header("Authorization", "Basic " + auth)
    if token:
        request.add_header("X-Mbackup-Lease", token)
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_rewriting_roots(test_dir, client_config, server_data, server_lines):
    """Erase data from old roots, as described in README.md."""
    client = "target/release/mbackup"
    src = os.path.join(test_dir, "erase")
    users = os.path.join(src, "db", "users.sql.zst")
    other = os.path.join(src, "db", "other.sql.zst")
    folder = os.path.join(src, "uploads", "user-1234")
    photo = os.path.join(folder, "photo")
    os.makedirs(os.path.dirname(users))
    os.makedirs(folder)

    def write_dump(path, rows):
        data = subprocess.run(["zstd", "-q"], input="".join(rows).encode(), stdout=subprocess.PIPE, check=True).stdout
        with open(path, "wb") as fi:
            fi.write(data)

    needle = "secret@example.com"
    rows = [f"{i}\tuser{i}@example.com\n" for i in range(2000)]
    rows.insert(500, f"x\t{needle}\n")
    write_dump(users, rows)
    write_dump(other, ["nothing to see\n"] * 100)
    # An empty file matching the pattern must not stop the erase
    open(os.path.join(src, "db", "empty.sql.zst"), "w").close()
    with open(photo, "w") as fi:
        fi.write("a picture")

    backup = [client, "-c", client_config, "backup", "--hostname", "erase", "--cache-db",
              os.path.join(test_dir, "erase-cache.db"), "--dir", src]
    subprocess.check_call(backup)
    more_rows = rows + [f"y\t{needle}\n", "2000\tlast@example.com\n"]
    write_dump(users, more_rows)
    subprocess.check_call(backup)

    admin_config = os.path.join(test_dir, "admin.toml")
    with open(admin_config, "w") as f:
        f.write(
            """
user="admin"
password="hunter3"
encryption_key="correcthorsebatterystaple"
server="http://localhost:31782"
cache_dir="%s"
""" % os.path.join(test_dir, "downloads")
        )
    os.chmod(admin_config, 0o600)
    admin = [client, "-c", admin_config]

    def json_lines(args, **kwargs):
        out = subprocess.run(args, stdout=subprocess.PIPE, check=True, **kwargs).stdout
        return [json.loads(line) for line in out.decode().splitlines()]

    def roots():
        return json_lines(admin + ["roots", "--json", "--hostname", "erase"])

    original = roots()
    if len(original) != 2:
        raise Exception("Expected two roots")
    first = original[0]
    listing = json_lines(admin + ["ls", "--json", "--match", f"{src}/db/*.zst", str(first["id"])])
    if sorted(e["path"] for e in listing) != [os.path.join(src, "db", "empty.sql.zst"), other, users]:
        raise Exception(f"Bad listing {listing}")
    old_chunks = json.dumps([e for e in listing if e["path"] == users][0]["chunks"]).encode()

    removal = json.dumps({"path": folder, "remove": True}).encode()

    # Only admins may change roots
    for user, password in [("backup", "hunter1"), ("restore", "hunter2")]:
        as_user = admin + ["--user", user, "--password", password]
        expect_failure(
            as_user + ["replace-root", str(first["id"]), "--expect", first["hash"]], "401", input=removal
        )
        expect_failure(as_user + ["swap-root", str(first["id"]), first["hash"], first["hash"]], "401")
    expect_failure(
        admin + ["replace-root", str(first["id"]), "--expect", "0" * 64], "not the expected", input=removal
    )

    # While someone holds the lease nothing can be deleted by anyone else
    held = admin + ["with-lease", "--"]
    expect_failure(held + ["env", "-u", "MBACKUP_LEASE"] + admin + ["prune"], "Another client holds")
    expect_failure(
        admin + ["delete-root", str(first["id"])], "423", env={**os.environ, "MBACKUP_LEASE": "0" * 64}
    )

    # The checks done by the server itself
    bucket = next(line.split("put root ")[1].split("/")[0] for line in server_lines if "put root " in line)
    admin_auth = ("admin", "hunter3")
    status, token = http_status("POST", f"/maintenance/{bucket}", *admin_auth)
    if status != 200:
        raise Exception("Unable to take the lease")
    swap = f"/roots/{bucket}/{first['id']}"
    for body, expected in [(f"{'0' * 64}\0{'1' * 64}", 409), (f"{first['hash']}\0{'1' * 64}", 412)]:
        status, _ = http_status("POST", swap, *admin_auth, body=body.encode(), token=token)
        if status != expected:
            raise Exception(f"Swap gave {status} rather than {expected}")
    # Chunks can only be deleted while frozen, and nothing can be stored or swapped then
    some_chunk = f"/chunks/{bucket}/{'1' * 64}"
    status, _ = http_status("DELETE", some_chunk, *admin_auth, token=token)
    if status != 423:
        raise Exception(f"Delete chunk without a freeze gave {status}")
    freeze = f"/maintenance/{bucket}/freeze"
    no_change = f"{first['hash']}\0{first['hash']}".encode()
    for method, put_expected, swap_expected in [("POST", 503, 409), ("DELETE", 200, 200)]:
        http_status(method, freeze, *admin_auth, token=token)
        status, _ = http_status(
            "PUT", f"/roots/{bucket}/frozen", "backup", "hunter1", body=first["hash"].encode()
        )
        if status != put_expected:
            raise Exception(f"Put root gave {status} rather than {put_expected}")
        status, _ = http_status("POST", swap, *admin_auth, body=no_change, token=token)
        if status != swap_expected:
            raise Exception(f"Swap gave {status} rather than {swap_expected}")
    status, _ = http_status("PUT", freeze, *admin_auth, token=token)
    if status != 423:
        raise Exception(f"Renewing an ended freeze gave {status}")
    http_status("DELETE", f"/maintenance/{bucket}", *admin_auth, token=token)
    for root in json_lines(admin + ["roots", "--json", "--hostname", "frozen"]):
        subprocess.check_call(admin + ["delete-root", str(root["id"])])

    erase = held + [sys.executable, "tools/erase_example.py", "-c", admin_config, "--mbackup", client,
                    "--match", f"{src}/db/*.sql.zst", "--needle", needle]

    # A failing pipeline must not change anything
    fake_bin = os.path.join(test_dir, "bin")
    os.mkdir(fake_bin)
    with open(os.path.join(fake_bin, "zstd"), "w") as fi:
        fi.write('#!/bin/sh\n[ "$1" = -dc ] && exec %s -dc\nhead -c 10\nexit 1\n' % shutil.which("zstd"))
    os.chmod(os.path.join(fake_bin, "zstd"), 0o700)
    broken_path = {**os.environ, "PATH": fake_bin + os.pathsep + os.environ["PATH"]}
    expect_failure(erase, "CalledProcessError", env=broken_path)

    dry = json_lines(erase + ["--dry"])
    if [d["paths"] for d in dry] != [[users], [users]]:
        raise Exception(f"Bad dry run {dry}")
    if roots() != original:
        raise Exception("Roots changed without a successful erase")

    changes = json_lines(erase)
    if [c["old_hash"] for c in changes] != [r["hash"] for r in original]:
        raise Exception(f"Bad changes {changes}")
    replaced = roots()
    for old, new in zip(original, replaced):
        if (old["id"], old["time"]) != (new["id"], new["time"]) or old["hash"] == new["hash"]:
            raise Exception("Root was not replaced in place")
    if json_lines(erase):
        raise Exception("Second erase changed something")

    restores = 0

    def restore(root):
        nonlocal restores
        restores += 1
        dest = os.path.join(test_dir, f"erase-restore-{restores}")
        subprocess.check_call(
            [client, "-c", client_config, "--user", "restore", "--password", "hunter2", "restore",
             str(root["id"]), "--pattern", "/", "--dest", dest]
        )
        return dest

    def content(dest, path):
        with open(os.path.join(dest, path[1:]), "rb") as fi:
            data = fi.read()
        return subprocess.run(["zstd", "-dc"], input=data, stdout=subprocess.PIPE, check=True).stdout.decode()

    def check_users(root, expected):
        dest = restore(root)
        if content(dest, users) != "".join(expected):
            raise Exception("Bad content of the rewritten file")
        with open(os.path.join(dest, other[1:]), "rb") as a, open(other, "rb") as b:
            if a.read() != b.read():
                raise Exception("Unrelated file changed")

    check_users(replaced[0], [r for r in rows if needle not in r])
    check_users(replaced[1], [r for r in more_rows if needle not in r])

    # Undo, and redo
    swap_back = admin + ["swap-root", str(first["id"])]
    subprocess.check_call(swap_back + [replaced[0]["hash"], first["hash"]])
    check_users(first, rows)
    subprocess.check_call(swap_back + [first["hash"], replaced[0]["hash"]])

    # Remove a whole folder from all roots
    for root in replaced:
        subprocess.run(
            admin + ["replace-root", str(root["id"]), "--expect", root["hash"]], input=removal, check=True
        )
    for root in roots():
        if os.path.exists(os.path.join(restore(root), folder[1:])):
            raise Exception("Folder was not removed")

    # The old data remains until pruned
    subprocess.run(admin + ["get"], input=old_chunks, stdout=subprocess.DEVNULL, check=True)
    orphan = os.path.join(server_data, "data", bucket, "ab", "c" * 62)
    old_upload = os.path.join(server_data, "data", "upload", bucket, "left-behind")
    for path in [orphan, old_upload]:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fi:
            fi.write("left behind")
    os.utime(old_upload, (0, 0))
    subprocess.check_call(admin + ["prune"])
    expect_failure(admin + ["get"], "404", input=old_chunks)
    expect_failure(swap_back + [roots()[0]["hash"], first["hash"]], "404")
    if os.path.exists(orphan) or os.path.exists(old_upload):
        raise Exception("Orphaned files were not removed")
    subprocess.check_call(
        [client, "-c", client_config, "--user", "restore", "--password", "hunter2", "validate", "--full"]
    )

    # A root which has lost a chunk can still be changed, but it cannot be swapped back in
    old = roots()[0]
    entries = json_lines(admin + ["ls", "--json", "--match", other, str(old["id"])])
    lost = entries[0]["chunks"][0]
    _, token = http_status("POST", f"/maintenance/{bucket}", *admin_auth)
    http_status("POST", freeze, *admin_auth, token=token)
    status, _ = http_status("DELETE", f"/chunks/{bucket}/{lost}", *admin_auth, token=token)
    if status != 200:
        raise Exception(f"Unable to delete a chunk: {status}")
    http_status("DELETE", f"/maintenance/{bucket}", *admin_auth, token=token)
    res = subprocess.run(
        admin + ["replace-root", str(old["id"]), "--expect", old["hash"]],
        input=json.dumps({"path": users, "remove": True}).encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
    )
    print(res.stdout.decode(errors="replace").removesuffix("\n"), flush=True)
    if b"already broken" not in res.stdout:
        raise Exception("Expected a warning about the broken root")
    expect_failure(swap_back + [roots()[0]["hash"], old["hash"]], "missing")
    for root in roots():
        subprocess.check_call(admin + ["delete-root", str(root["id"])])


def test_backup_during_prune(test_dir, client_config, server_lines):
    """A backup which overlaps a prune must not store a root referring to deleted chunks."""
    client = "target/release/mbackup"
    src = os.path.join(test_dir, "overlap")
    os.mkdir(src)
    admin = [client, "-c", client_config, "--user", "admin", "--password", "hunter3"]
    restore = [client, "-c", client_config, "--user", "restore", "--password", "hunter2"]
    held, release = threading.Event(), threading.Event()

    class Proxy(http.server.BaseHTTPRequestHandler):
        """Forwards to the server, but holds the first new root until released."""

        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def forward(self):
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            if self.command == "PUT" and self.path.startswith("/roots/") and not held.is_set():
                held.set()
                release.wait(60)
            upstream = http.client.HTTPConnection("127.0.0.1", 31782)
            headers = {k: v for k, v in self.headers.items() if k.lower() != "host"}
            upstream.request(self.command, self.path, body, headers)
            response = upstream.getresponse()
            data = response.read()
            self.send_response(response.status)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_PUT = do_POST = do_HEAD = forward

    def write(name, text):
        with open(os.path.join(src, name), "w") as fi:
            fi.write(text)

    def backup_overlapping(meanwhile):
        """Back up, running `meanwhile` just before the root is stored."""
        held.clear()
        release.clear()
        process = subprocess.Popen(
            [client, "-c", client_config, "--server", "http://127.0.0.1:31783", "backup",
             "--hostname", "overlap", "--cache-db", os.path.join(test_dir, "overlap-cache.db"),
             "--dir", src],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            if not held.wait(60):
                raise Exception("The backup did not store a root")
            meanwhile()
        finally:
            release.set()
            out = process.communicate(timeout=120)[0].decode(errors="replace")
            print(out.removesuffix("\n"), flush=True)
        if process.returncode != 0:
            raise Exception("The backup failed")
        subprocess.check_call(restore + ["validate", "--full"])
        return out

    def root_count():
        out = subprocess.run(admin + ["roots", "--json", "--hostname", "overlap"], stdout=subprocess.PIPE, check=True)
        return len(out.stdout.splitlines())

    def prune_and_change():
        subprocess.check_call(admin + ["prune"])
        write("live", "version 2, changed while backing up")

    def prune_unrelated():
        subprocess.run(admin + ["put"], input=b"not part of any backup", check=True)
        subprocess.check_call(admin + ["prune"])

    write("stable", "unchanged")
    write("live", "version 1")
    proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 31783), Proxy)
    proxy.daemon_threads = True
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        # The prune deletes what has just been uploaded, so the backup has to start over
        out = backup_overlapping(prune_and_change)
        if "the root was not stored" not in out or root_count() != 1:
            raise Exception("A root referring to deleted chunks was stored")

        # Everything this backup uses is kept by the root above, so its root can be stored as is
        out = backup_overlapping(prune_unrelated)
        if "storing its root" not in out or root_count() != 2:
            raise Exception("The root of the unaffected backup was not stored")
    finally:
        proxy.shutdown()
        proxy.server_close()

    # Also clients which do not tell what they are synced to must have uploaded the listing
    bucket = next(line.split("put root ")[1].split("/")[0] for line in server_lines if "put root " in line)
    status, _ = http_status("PUT", f"/roots/{bucket}/overlap", "backup", "hunter1", body=("0" * 64).encode())
    if status != 412:
        raise Exception(f"Storing a root without a listing gave {status}")


def main():
    subprocess.check_call(["cargo", "build", "--release"])
    test_dir = None
    server = None
    try:
        test_dir = tempfile.mkdtemp()
        in_dir = os.path.join(test_dir, "in")

        # Write config file for the server
        server_config = os.path.join(test_dir, "mbackupd.toml")
        with open(server_config, "w") as f:
            f.write(
                """
verbosity="Info"
bind="127.0.0.1:31782"

[[users]]
name="backup"
password="hunter1"
access_level="Put"

[[users]]
name="restore"
password="hunter2"
access_level="Get"

[[users]]
name="admin"
password="hunter3"
access_level="Delete"
"""
            )
        # The server refuses to start if the config is group- or world-readable.
        os.chmod(server_config, 0o600)

        # Start the server with stderr piped so we can watch for the ready banner.
        server_data = os.path.join(test_dir, "server")
        os.mkdir(server_data)
        server = subprocess.Popen(
            [
                "target/release/mbackupd",
                "--config",
                server_config,
                "--data-dir",
                server_data,
            ],
            stderr=subprocess.PIPE,
        )

        # Drain stderr in a background thread: print every line to the terminal
        # and set an event once the startup banner appears.
        server_ready = threading.Event()
        server_stderr_eof = threading.Event()
        server_lines = []

        def drain_stderr():
            for raw in server.stderr:
                line = raw.decode(errors="replace").rstrip()
                print(f"[server] {line}", flush=True)
                server_lines.append(line)
                if "Notify started HgWiE0XJQKoFzmEzLuR9Tv0bcyWK0AR7N" in line:
                    server_ready.set()
            server_stderr_eof.set()

        threading.Thread(target=drain_stderr, daemon=True).start()

        # Wait until the server signals readiness or its stderr closes (crash).
        while not server_ready.is_set() and not server_stderr_eof.is_set():
            threading.Event().wait(0.05)
        if not server_ready.is_set():
            raise Exception(f"Server failed to start (exit code {server.wait()})")

        # Write configuration for the client
        client_config = os.path.join(test_dir, "mbackup.toml")
        with open(client_config, "w") as f:
            f.write(
                """
user="backup"
password="hunter1"
encryption_key="correcthorsebatterystaple"
server="http://localhost:31782"
hostname="test"
backup_dirs=["%s"]
cache_db="%s"
"""%(in_dir, os.path.join(test_dir, "cache.db"))
            )
        os.chmod(client_config, 0o600)

        # Create some test files and links
        d1 = os.path.join(in_dir, "k")
        os.makedirs(d1)
        a = os.path.join(d1, "a")
        b = os.path.join(d1, "b")
        c = os.path.join(d1, "c")
        e = os.path.join(d1, "e")
        f = os.path.join(d1, "f")
        g = os.path.join(d1, "g")
        h = os.path.join(d1, "h")
        i = os.path.join(d1, "i")
        with open(a, "w") as fi:
            fi.write("test1")
        with open(b, "w") as fi:
            fi.write("test1")
        with open(c, "w") as fi:
            fi.write("test2" * 1024 * 1024)
        with open(e, "w") as fi:
            fi.write("test3")
        with open(f, "w") as fi:
            fi.write("x" * 1024 * 1024 * 50)
        os.symlink(i, h)

        # Backup the files and validate the files
        subprocess.check_call(["target/release/mbackup", "-c", client_config, "backup"])
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "restore",
                "--password",
                "hunter2",
                "validate",
                "--full",
            ]
        )

        # Recover from backup
        r1 = os.path.join(test_dir, "r1")
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "restore",
                "--password",
                "hunter2",
                "restore",
                "1",
                "--pattern",
                "/",
                "--dest",
                r1,
            ]
        )

        # Validate backup config
        with open(os.path.join(r1, a[1:]), "r") as fi:
            if fi.read() != "test1":
                raise Exception("Bad restore 1")

        with open(os.path.join(r1, b[1:]), "r") as fi:
            if fi.read() != "test1":
                raise Exception("Bad restore 2 ")

        with open(os.path.join(r1, c[1:]), "r") as fi:
            if fi.read() != "test2" * 1024 * 1024:
                raise Exception("Bad restore 3")

        with open(os.path.join(r1, e[1:]), "r") as fi:
            if fi.read() != "test3":
                raise Exception("Bad restore 4")

        with open(os.path.join(r1, f[1:]), "r") as fi:
            if fi.read() != "x" * 1024 * 1024 * 50:
                raise Exception("Bad restore 5")

        if os.readlink(os.path.join(r1, h[1:])) != i:
            raise Exception("Bad restore link 1")

        # Modify state
        with open(g, "w") as fi:
            fi.write("test4")
        os.unlink(b)
        os.unlink(e)

        # Backup new state
        subprocess.check_call(["target/release/mbackup", "-c", client_config, "backup"])

        # Remove the old root, prune all unused items and validate the content
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "admin",
                "--password",
                "hunter3",
                "delete-root",
                "1",
            ]
        )
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "admin",
                "--password",
                "hunter3",
                "prune",
            ]
        )
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "restore",
                "--password",
                "hunter2",
                "validate"
            ]
        )

        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "restore",
                "--password",
                "hunter2",
                "validate",
                "--full",
            ]
        )

        # Recover from the second backup
        r2 = os.path.join(test_dir, "r2")
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "restore",
                "--password",
                "hunter2",
                "restore",
                "2",
                "--pattern",
                "/",
                "--dest",
                r2,
            ]
        )

        # And check the content
        with open(os.path.join(r2, a[1:]), "r") as fi:
            if fi.read() != "test1":
                raise Exception("Bad restore 6")

        if os.path.exists(os.path.join(r2, b[1:])):
            raise Exception("Bad restore 7")

        with open(os.path.join(r2, c[1:]), "r") as fi:
            if fi.read() != "test2" * 1024 * 1024:
                raise Exception("Bad restore 8")

        if os.path.exists(os.path.join(r2, e[1:])):
            raise Exception("Bad restore 9")

        with open(os.path.join(r2, f[1:]), "r") as fi:
            if fi.read() != "x" * 1024 * 1024 * 50:
                raise Exception("Bad restore 10")

        with open(os.path.join(r2, g[1:]), "r") as fi:
            if fi.read() != "test4":
                raise Exception("Bad restore 11")

        if os.readlink(os.path.join(r1, h[1:])) != i:
            raise Exception("Bad restore link 2")

        # Recreate e
        with open(e, "w") as fi:
            fi.write("test3")

        # Perform backup. This is the first backup after a prune, so it must pick up the
        # tombstone log incrementally rather than throwing the whole remote cache away.
        out = run_client_capture(["target/release/mbackup", "-c", client_config, "backup"])
        if "deleted chunks reported" not in out:
            raise Exception("Backup after prune did not apply the tombstone log")
        if "rebuilt from scratch" in out:
            raise Exception("Backup after prune fell back to a full cache rebuild")
        r3 = os.path.join(test_dir, "r3")

        # And restorm from the backup
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "restore",
                "--password",
                "hunter2",
                "restore",
                "3",
                "--pattern",
                "/",
                "--dest",
                r3,
            ]
        )

        # Check that e is as we expect,
        # the recover of e would fail here if the cache invalidation timings in the server did not work
        # as we would think the server would allready have e when performing the backup
        with open(os.path.join(r3, e[1:]), "r") as fi:
            if fi.read() != "test3":
                raise Exception("Bad restore 12")

        # With no prune in between, the next backup must not invalidate anything at all.
        out = run_client_capture(["target/release/mbackup", "-c", client_config, "backup"])
        if "deleted chunks reported" in out or "rebuilt from scratch" in out:
            raise Exception("Backup invalidated the remote cache without a prune")

        # A watermark the server can no longer serve (here: one from the future, as happens
        # when the server database is reset) must fall back to a full rebuild rather than
        # silently trusting a stale cache.
        cache = sqlite3.connect(os.path.join(test_dir, "cache.db"))
        cache.execute(
            "REPLACE INTO kvp (key, value) VALUES ('deleted_seq', ?)", (10**9,)
        )
        cache.commit()
        cache.close()
        out = run_client_capture(["target/release/mbackup", "-c", client_config, "backup"])
        if "rebuilt from scratch" not in out:
            raise Exception("Unservable watermark did not trigger a cache rebuild")

        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "restore",
                "--password",
                "hunter2",
                "validate",
                "--full",
            ]
        )

        test_rewriting_roots(test_dir, client_config, server_data, server_lines)
        test_backup_during_prune(test_dir, client_config, server_lines)

        # Delete all the content
        subprocess.check_call(
            [
                "target/release/mbackup",
                "-c",
                client_config,
                "--user",
                "admin",
                "--password",
                "hunter3",
                "prune",
                "--age",
                "0",
            ]
        )

        # And kill the server
        if server.returncode != None:
            raise Exception("Server terminated early")
        server.terminate()
        server.wait()
        server = 0

        # Check that the prune got rid of most of the data
        usage = 0
        for dirpath, dirnames, filenames in os.walk(server_data):
            for f in filenames:
                usage += os.path.getsize(os.path.join(dirpath, f))
        if usage > 1024 * 1024:
            raise Exception("Prune did not remove enough data")
    finally:
        # Kill the server
        if server:
            server.terminate()
            server.wait()
        # And empty the test folder
        if test_dir:
            shutil.rmtree(test_dir)


if __name__ == "__main__":
    main()
