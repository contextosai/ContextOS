import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "kubeconform-retry.sh"
DOWNLOAD = "stdin - ConfigMap x failed validation: failed downloading schema at https://example"


class Retry(unittest.TestCase):
    def run_with(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "kubeconform"
            fake.write_text(f'#!/usr/bin/env bash\ncd "{tmp}"; cat > stdin; echo "$@" > args; echo x >> calls; n=$(wc -l < calls)\n{body}\n')
            fake.chmod(0o755)
            env = {**os.environ, "KUBECONFORM": str(fake), "KUBECONFORM_CACHE": f"{tmp}/cache", "KUBECONFORM_RETRY_SECONDS": "0"}
            done = subprocess.run([str(SCRIPT), "-strict", "-summary"], input="kind: ConfigMap\n", text=True, capture_output=True, env=env)
            return done.returncode, len((Path(tmp) / "calls").read_text().split()), (Path(tmp) / "stdin").read_text(), (Path(tmp) / "args").read_text().split()

    def test_a_failed_download_is_retried_with_the_same_manifests(self):
        code, calls, stdin, args = self.run_with(f'[ $n -ge 3 ] || {{ echo "{DOWNLOAD}"; echo "Valid: 0, Invalid: 0, Errors: 1"; exit 1; }}')
        self.assertEqual((code, calls, stdin), (0, 3, "kind: ConfigMap\n"))
        self.assertEqual(args[0], "-cache")
        self.assertEqual(args[2:], ["-strict", "-summary"])

    def test_an_invalid_manifest_fails_at_once(self):
        self.assertEqual(self.run_with('echo "Valid: 0, Invalid: 1, Errors: 0"; exit 1')[:2], (1, 1))

    def test_an_invalid_manifest_beside_a_failed_download_fails_at_once(self):
        self.assertEqual(self.run_with(f'echo "{DOWNLOAD}"; echo "Valid: 0, Invalid: 1, Errors: 1"; exit 1')[:2], (1, 1))

    def test_a_download_that_never_works_fails(self):
        self.assertEqual(self.run_with(f'echo "{DOWNLOAD}"; echo "Valid: 0, Invalid: 0, Errors: 1"; exit 1')[:2], (1, 5))


if __name__ == "__main__":
    unittest.main()
