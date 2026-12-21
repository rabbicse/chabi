"""grid.sh: a missing browser suite is a FAIL, never a skip that passes."""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class GridTest(unittest.TestCase):
    def run_grid(self, spec):
        with tempfile.TemporaryDirectory() as d:
            for f in ("grid.sh", "stacks.json"):
                shutil.copy(os.path.join(HERE, f), d)
            # Stand-ins: the stack always starts, verify.py always passes.
            with open(os.path.join(d, "run-stack.sh"), "w") as f:
                f.write("#!/usr/bin/env bash\nexit 0\n")
            os.chmod(os.path.join(d, "run-stack.sh"), 0o755)
            with open(os.path.join(d, "verify.py"), "w") as f:
                f.write("import sys\nsys.exit(0)\n")
            env = dict(os.environ, TRANSPORTS="rest", GRID_SPEC=spec)
            return subprocess.run(["bash", os.path.join(d, "grid.sh"), "vite-go"], env=env, capture_output=True, text=True, timeout=60)

    def test_missing_spec_fails_the_grid(self):
        r = self.run_grid("/nonexistent/contract.spec.ts")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL", r.stdout.splitlines()[-1])
        self.assertNotIn("skip", r.stdout.splitlines()[-1])


if __name__ == "__main__":
    unittest.main()
