#!/usr/bin/env python3
"""Remove all lines containing a string from zstd compressed files in every root.

Note that "user-1" also matches "user-12", so choose the string with care, and look at the
result of --dry first. Then run it holding the maintenance lease:

    mbackup -c admin.toml with-lease -- python3 tools/erase_example.py \\
        -c admin.toml --match '/var/backups/db/*.sql.zst' --needle user@example.com \\
        --audit erase.log

Check the result, `mbackup swap-root` can still undo it. Then delete the old data:

    mbackup -c admin.toml prune

The audit log contains paths, which may be personal data.
"""

import argparse
import json

from mbackup import MBackup

# grep exits with 1 when it selects no lines, which is not an error here
COUNT = 'zstd -dc | { LC_ALL=C grep -a -c -F -e "$NEEDLE" || [ $? = 1 ]; }'
REWRITE = 'zstd -dc | { LC_ALL=C grep -a -v -F -e "$NEEDLE" || [ $? = 1 ]; } | zstd'


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-c", "--config", required=True, help="mbackup config of an admin")
    parser.add_argument("--mbackup", default="mbackup", help="the mbackup binary")
    parser.add_argument("--match", action="append", required=True, help="glob of paths")
    parser.add_argument("--needle", required=True, help="remove lines containing this")
    parser.add_argument("--audit", help="append a record of the changes to this file")
    parser.add_argument("--dry", action="store_true", help="only show what would change")
    args = parser.parse_args()
    if not args.needle or "\n" in args.needle:
        parser.error("the needle must be a single non empty line")

    mbackup = MBackup([args.mbackup, "-c", args.config])
    changed = mbackup.rewrite_roots(
        args.match, COUNT, REWRITE, env={"NEEDLE": args.needle}, dry=args.dry
    )
    for root, paths, result in changed:
        record = {**root, "paths": paths}
        if result:
            record.update(result)
        line = json.dumps(record)
        print(line, flush=True)
        if args.audit and not args.dry:
            with open(args.audit, "a") as audit:
                audit.write(line + "\n")


if __name__ == "__main__":
    main()
