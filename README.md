# MerkelBackup

[![CI](https://github.com/antialize/MerkelBackup/actions/workflows/rust.yml/badge.svg)](https://github.com/antialize/MerkelBackup/actions/workflows/rust.yml)
[![MIT licensed](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)


MerkelBackup is a simple backup solution based on merkel trees. MerkelBackup backups are:
* Incremental: Files are split into chunks of 64MB and only changed chunks are stored.
* Encrypted: The data on the server is encrypted using chacha20, so that a compromise of the backup server does not leak the data.
* Deduplicated: File chunks and folders are stored by hash value in the merkel tree on the server, so duplicate files even from different servers are only stored once.
* Checksumed: File chenks and folders are stored in a merkel tree by hash value on the server, and the integrity of the data is validated on restore.

MerkelBackup consists of a server mbackupd and a client mbackup. The client connects to the server over a REST api.

# Installing
To install the server and client extract the source and run
```sh
cargo build --release
cargo install --path . --root /usr
```

# Running the server
First create a config file in /etc/mbackupd.toml with content like below:
```toml
bind = "0.0.0.0:3321"
data_dir = "/var/mbackup"
ssl_cert = "/etc/cert.pxf"
ssl_key = "hunter1"

[[users]]
name = "backup"
password = "hunter2"
access_level = "Put"

[[users]]
name = "recover"
password = "hunter3"
access_level = "Get"

[[users]]
name = "admin"
password = "hunter4"
access_level = "Delete"
```

Make sure that `/etc/cert.pxf` is a valid DER-formatted PKCS #12 archive for the host the backup server is running on,
and that `ssl_key` is the key the certificiate is encrypted with. To generate a .pfx from an openssl certificate run
```sh
openssl pkcs12 -export -out cert.pfx -inkey key.pem -in cert.pem -certfile chain_certs.pem
```

Also make sure that the `/var/mbackup` directory exists and is writable by whatever user you want the server to run as.

Finally you can run the backup server as
```sh
mbackup -c /etc/mbackupd.toml
```

**Note** that the server does not demonize, if you want that create a systemd service file or run the server through docker. Also note that the server uses simple http basic auth, and that the passwords are stored in plain text, so use long auto generated passwords like the output from
``sh 
pwgen -n 30
``

# Running the client
First create a config file in /etc/mbackup.toml with content like below:
```toml
user = "backup"
password = "hunter2"
encryption_key = "MySecretEncryptionKey"
server = "https://backup.example.com"
backup_dirs = [
    "/home/importantuser",
    "/var/importantdata",
]
cache_db = "/var/cache/mbackup/cache.db"
```
Make sure that the `/var/cache/mbackup/` dir exists and is writable by whatever user the backup client should be run as.

To perform a backup run
```sh
mbackup backup
```

To recover from a backup run
```sh
mbackup -c /etc/mbackup.toml --user recover --password hunter3 roots
```
To get a list of backup roots, find the `id` of the root you want to restore from (say 42) and run
```sh
mbackup -c /etc/mbackup.toml --user recover --password hunter3 restore 42 -p /home/importantuser/mydir
```

To remove old backups and free up space run
```sh
mbackup -c /etc/mbackup.toml --user admin --password hunter4 prune --age 90
```
This will remove all backups older than 90 days.

Without `--age` or `--exponential`, `prune` only deletes data which no backup refers to.

To validate the integrety of the backedup date run
```sh
mbackup -c /etc/mbackup.toml --user recover --password hunter3 validate --full
```

# Removing data from old backups
To erase for instance personal data, the content of existing backups can be changed by a script
running as a user with `access_level = "Delete"`. It can list backups and their files, read a
file, store new content and point a backup at it:

```sh
mbackup roots --json
mbackup ls --json --match '/var/backups/db/*.sql.zst' 42
mbackup get      # reads a chunk list from stdin, writes the content to stdout
mbackup put      # stores stdin, prints the chunk list and size
mbackup replace-root 42 --expect <hash>   # reads changes from stdin
mbackup swap-root 42 <current hash> <earlier hash>
```

With `--json` there is one object per line, and logs go to stderr. In `--match`, which can be
repeated, `*` does not match `/` but `**` does.

`replace-root` reads one change per line, and prints the old and new hash of the backup:

```json
{"path": "/var/backups/db/users.sql.zst", "chunks": ["..."], "size": 123}
{"path": "/srv/uploads/user-1234", "remove": true}
```

mbackup knows nothing about compression or database formats, so to remove part of a file the
script has to replace the whole file. Removing a folder removes everything below it. Changes of
plugin entries must also give the `plugin` field printed by `ls`. Their content can only be changed
if the plugin implements `rewrite_ent`, but they can always be removed.

The new listing and chunks must be on the server before a backup is changed. If it already referred
to other chunks which are missing, `replace-root` only warns, while `swap-root` refuses.

## Scripts
`tools/mbackup.py` contains helpers for doing this from python, and `tools/erase_example.py` uses
them to remove all lines containing a string from zstd compressed dumps in all backups:

```sh
alias mb='mbackup -c /etc/mbackup-admin.toml'
mb with-lease -- python3 tools/erase_example.py -c /etc/mbackup-admin.toml \
    --match '/var/backups/db/*.sql.zst' --needle user@example.com --dry
# then the same without --dry, adding --audit erase.log
mb prune
```

When writing your own script:

* Fail if any step of a pipeline fails (`set -o pipefail`). `put` may already have stored truncated
  output, which must then not be used.
* Leave files with nothing to remove alone, as compressing them again may give different content.
* Record the old and new hashes, `swap-root` needs them. Paths may be personal data, so store the
  record with care.
* Read files with `ls` and `get`, not `cat`, which downloads the whole listing every time.
* Every distinct version of a file is downloaded and uploaded, so filter each only once, run close
  to the server and use `--cache-dir` (or `cache_dir` in the config). Downloaded data is then kept
  on disk, still encrypted, limited to `--cache-size` GiB (default 10).

## Things to be aware of
* The old data stays on the server until `prune` is run, and until then `swap-root` can undo a
  change. Pause scheduled prunes until you have checked the result.
* Remove the data from the backed up machines first, or the next backup will store it again.
* Look for copies of the data under other paths, with a broader `--match`.
* `prune`, `delete-root` and the commands changing backups take a lease on the server, so only
  one of them can run at a time. `with-lease` holds it while a script runs, and the commands in the
  script share it.
* A script or `prune` which is killed leaves every backup intact, and can be run again. The lease
  expires after two minutes.
* While a backup cannot be read, `prune` frees no space. `delete-root` can remove such a backup.
  The config used for `prune` and for changing backups must load the plugins used by the backups.
* While `prune` deletes data, backups wait before storing their result. They give up after about
  12 minutes, so avoid running them during a prune which has very much to delete.
* Each server and each encryption key must be handled separately.
* Copies or snapshots of the server's data folder, restored files and remains on disk are not
  covered. The `cache.db` on backed up machines keeps the paths of removed files.
* Delete the cache folder when you are done erasing.

**Upgrading:** the server and the client used for `prune` and `delete-root` must be upgraded
together, as older clients are not allowed to delete. Clients only doing backups keep working, but
should be upgraded too: an older one which overlaps a `prune` can store a backup with missing
content. Plugins do not have to be rebuilt.

# Stability
This software has has not been tested extensively so use it at your own peril.
