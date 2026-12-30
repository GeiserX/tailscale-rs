"""Run publish-crates.sh with stand-ins for cargo, curl and sleep. Nothing is uploaded."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().with_name("publish-crates.sh")
CRATES = re.search(r"^CRATES=\((.*?)^\)", SCRIPT.read_text(), re.M | re.S)[1].split()
CRATE = CRATES[2]
FAILED = f"error: failed to publish {CRATE} v1.2.3 to registry at https://crates.io\n\nCaused by:\n  "
SERVER = FAILED + "the remote server responded with an error (status 500 Internal Server Error): Internal Server Error"
BROKEN = FAILED + "[56] Failure when receiving data from the peer (Recv failure: Connection reset by peer)"
EXISTS = FAILED + (
    "the remote server responded with an error (status 400 Bad Request): "
    f"crate {CRATE}@1.2.3 already exists on crates.io index"
)
REFUSED = FAILED + "the remote server responded with an error (status 403 Forbidden): no permission"

# Try N of a crate fails with the text in <crate>.N, and works if there is no such file.
CARGO = """#!/bin/bash
[ "$1" = metadata ] && exec cat metadata.json
echo "$3" >> uploads
n=$(grep -cx "$3" uploads)
[ -f "$3.$n" ] || exit 0
cat "$3.$n" >&2
exit 101
"""
# Every crate exists. <crate>.live means that its new version does too. The file `down` holds the
# status that crates.io gives while it is down.
CURL = """#!/bin/bash
url="${!#}"
if [ -f down ]; then cat down; exit 0; fi
case "$url" in
  */1.2.3) crate=${url%/1.2.3}; [ -f "${crate##*/}.live" ] && printf 200 || printf 404 ;;
  *) printf 200 ;;
esac
"""
SLEEP = '#!/bin/bash\necho "$1" >> sleeps\n'


class PublishTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "bin").mkdir()
        for name, text in {"cargo": CARGO, "curl": CURL, "sleep": SLEEP}.items():
            path = self.root / "bin" / name
            path.write_text(text)
            path.chmod(0o755)
        packages = [{"name": name, "publish": None, "dependencies": []} for name in CRATES]
        self.write("metadata.json", json.dumps({"packages": packages}))
        self.write(
            "Cargo.toml",
            '[workspace.package]\nversion = "1.2.3"\n\n[workspace.dependencies]\n'
            'ts_a = { path = "ts_a", package = "geiserx_ts_a", version = "1.2.3" }\n',
        )

    def write(self, name, text=""):
        (self.root / name).write_text(text)

    def publish(self, *answers, success=True, **env):
        """Publish with these answers to the first uploads of CRATE. Return its uploads and waits."""
        for number, answer in enumerate(answers, 1):
            self.write(f"{CRATE}.{number}", answer)
        result = subprocess.run(
            ["bash", str(SCRIPT)], text=True, capture_output=True, cwd=self.root,
            env={
                "PATH": f"{self.root}/bin:{os.environ['PATH']}",
                "TS_RS_EXPERIMENT": "1", "CARGO_REGISTRY_TOKEN": "stand-in", **env,
            },
        )
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        uploads = (self.root / "uploads").read_text().split()
        # Only the crates before CRATE when the run stops there.
        self.assertEqual(list(dict.fromkeys(uploads)), CRATES if success else CRATES[:3])
        # 15 s is the pause after each crate.
        waits = [wait for wait in (self.root / "sleeps").read_text().split() if wait != "15"]
        return uploads.count(CRATE), waits

    def test_a_server_error_or_a_broken_connection_is_tried_again(self):
        self.assertEqual(self.publish(SERVER, BROKEN), (3, ["10", "20"]))

    def test_the_run_stops_after_the_last_try(self):
        self.assertEqual(self.publish(*[SERVER] * 5, success=False), (5, ["10", "20", "40", "80"]))

    def test_an_upload_that_worked_in_spite_of_the_error_is_not_repeated(self):
        self.write(f"{CRATE}.live")
        self.assertEqual(self.publish(SERVER), (1, ["10"]))

    def test_already_exists_after_a_server_error_counts_as_published(self):
        self.assertEqual(self.publish(SERVER, EXISTS), (2, ["10"]))

    def test_every_other_error_stops_the_run_at_once(self):
        self.assertEqual(self.publish(REFUSED, success=False), (1, []))

    def test_already_exists_at_the_first_try_stops_a_normal_run(self):
        self.write(f"{CRATE}.live")
        self.assertEqual(self.publish(EXISTS, success=False), (1, []))

    def test_a_crate_is_not_new_because_the_api_is_down(self):
        self.write("down", "503")
        self.assertEqual(self.publish(), (1, []))

    def test_a_resumed_run_uploads_only_what_is_missing(self):
        for name in CRATES[:2]:
            self.write(f"{name}.live")
        result = subprocess.run(
            ["bash", str(SCRIPT)], text=True, capture_output=True, cwd=self.root,
            env={
                "PATH": f"{self.root}/bin:{os.environ['PATH']}",
                "TS_RS_EXPERIMENT": "1", "CARGO_REGISTRY_TOKEN": "stand-in", "SKIP_PUBLISHED": "1",
            },
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.root / "uploads").read_text().split(), CRATES[2:])


if __name__ == "__main__":
    unittest.main()
