"""Helpers for scripts which change the content of old roots, see README.md.

The script must run under `mbackup with-lease`, and the old data is only gone after a following
`mbackup prune`. Until then `mbackup swap-root` can undo a change.
"""

import json
import os
import shlex
import subprocess


class MBackup:
    def __init__(self, command=("mbackup",)):
        """`command` is how to run mbackup, including global arguments such as -c"""
        self.command = shlex.join(command)

    def sh(self, pipeline, stdin="", env=None):
        """Run a bash pipeline and return its output, failing if any step fails"""
        return subprocess.run(
            ["bash", "-o", "pipefail", "-c", pipeline],
            input=stdin,
            stdout=subprocess.PIPE,
            text=True,
            check=True,
            env={**os.environ, **(env or {})},
        ).stdout

    def _json_lines(self, arguments):
        output = self.sh(f"{self.command} {arguments}")
        return [json.loads(line) for line in output.splitlines()]

    def roots(self):
        """Iterate over all roots, including those which appear while iterating"""
        seen = set()
        while new := [r for r in self._json_lines("roots --json") if r["id"] not in seen]:
            for root in new:
                seen.add(root["id"])
                yield root

    def ls(self, root, patterns):
        """The entries of a root matching any of the glob patterns"""
        matches = " ".join(f"--match {shlex.quote(p)}" for p in patterns)
        return self._json_lines(f"ls --json {matches} {root['id']}")

    def replace_root(self, root, changes):
        lines = "".join(json.dumps(change) + "\n" for change in changes)
        arguments = f"replace-root {root['id']} --expect {shlex.quote(root['hash'])}"
        return json.loads(self.sh(f"{self.command} {arguments}", lines))

    def rewrite_roots(self, patterns, count, rewrite, env=None, dry=False):
        """Rewrite the content of the files matching `patterns` in all roots.

        `count` is a pipeline which reads the content of a file on stdin and prints the number of
        things in it which must be removed. `rewrite` is a pipeline which reads the content and
        writes the new content. Both are only run once for each distinct file.

        Yields (root, paths, result) for every affected root, where result holds the old and new
        hash of the root, or is None when `dry` is set.
        """
        done = {}
        for root in self.roots():
            changes = []
            for entry in self.ls(root, patterns):
                # Folders, links and empty files have no content to remove anything from
                if not entry["chunks"] or entry["size"] == 0:
                    continue
                key = (entry.get("plugin"), entry["path"], tuple(entry["chunks"]))
                if key not in done:
                    done[key] = self._rewrite(entry["chunks"], count, rewrite, env, dry)
                if done[key] is None:
                    continue
                change = {"path": entry["path"], **done[key]}
                if "plugin" in entry:
                    change["plugin"] = entry["plugin"]
                changes.append(change)
            if changes:
                result = None if dry else self.replace_root(root, changes)
                yield root, [change["path"] for change in changes], result

    def _rewrite(self, chunks, count, rewrite, env, dry):
        stdin = json.dumps(chunks)
        get = f"{self.command} get"
        # Recompressing may change the bytes, so leave files with nothing to remove alone
        if int(self.sh(f"{get} | {count}", stdin, env)) == 0:
            return None
        if dry:
            return {}
        return json.loads(self.sh(f"{get} | {rewrite} | {self.command} put", stdin, env))
