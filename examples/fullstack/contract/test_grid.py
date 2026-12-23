"""grid.sh: a missing browser suite is a FAIL, never a skip that passes; the browser run
names the contract suite through E2E_SPEC (playwright.config.ts matches only
fullstack.spec.ts without it)."""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class GridTest(unittest.TestCase):
    def run_grid(self, d, spec, stack="vite-go", transports="rest", make_folder=True, stacks=None):
        # The layout grid.sh expects: <root>/examples/fullstack/{contract,e2e}.
        contract = os.path.join(d, "examples", "fullstack", "contract")
        e2e = os.path.join(d, "examples", "fullstack", "e2e")
        os.makedirs(contract)
        os.makedirs(e2e)
        shutil.copy(os.path.join(HERE, "grid.sh"), contract)
        shutil.copy(os.path.join(HERE, "stacks.json"), contract)
        if stacks is not None:
            with open(os.path.join(contract, "stacks.json"), "w") as f:
                f.write(stacks)
        if make_folder:
            os.makedirs(os.path.join(d, "examples", "fullstack", stack))
        # Stand-ins: the stack always starts, verify.py always passes, and npx records
        # its arguments and E2E_* environment, then passes.
        with open(os.path.join(contract, "run-stack.sh"), "w") as f:
            f.write("#!/usr/bin/env bash\nexit 0\n")
        os.chmod(os.path.join(contract, "run-stack.sh"), 0o755)
        with open(os.path.join(contract, "verify.py"), "w") as f:
            f.write("import sys\nsys.exit(0)\n")
        bindir = os.path.join(d, "bin")
        os.makedirs(bindir)
        record = os.path.join(d, "npx.txt")
        with open(os.path.join(bindir, "npx"), "w") as f:
            f.write('#!/usr/bin/env bash\n{ echo "args=$*"; env | grep "^E2E_" | sort; } > "$NPX_RECORD"\nexit 0\n')
        os.chmod(os.path.join(bindir, "npx"), 0o755)
        env = dict(os.environ, TRANSPORTS=transports, GRID_SPEC=spec, NPX_RECORD=record,
                   PATH=bindir + os.pathsep + os.environ["PATH"])
        env.pop("E2E_SPEC", None)
        r = subprocess.run(["bash", os.path.join(contract, "grid.sh"), stack], env=env,
                           capture_output=True, text=True, timeout=60)
        recorded = open(record).read() if os.path.exists(record) else None
        return r, recorded

    def test_missing_spec_fails_the_grid(self):
        with tempfile.TemporaryDirectory() as d:
            r, recorded = self.run_grid(d, "/nonexistent/contract.spec.ts")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL", r.stdout.splitlines()[-1])
        self.assertNotIn("skip", r.stdout.splitlines()[-1])
        self.assertIsNone(recorded, "playwright must not run without the suite")

    def test_browser_run_selects_the_contract_suite(self):
        with tempfile.TemporaryDirectory() as d:
            spec = os.path.join(d, "contract.spec.ts")
            open(spec, "w").close()
            r, recorded = self.run_grid(d, spec)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIsNotNone(recorded, "playwright did not run")
        lines = recorded.splitlines()
        self.assertIn("E2E_SPEC=contract.spec.ts", lines, recorded)
        self.assertIn("E2E_STACK=vite-go", lines, recorded)
        self.assertIn("E2E_TRANSPORT=rest", lines, recorded)
        self.assertIn("args=playwright test contract.spec.ts", lines, recorded)

    def test_unlisted_transport_is_na_not_a_pass(self):
        solo = ('[{"name": "solo", "transports": ["rest"], "origin": "http://localhost:1", '
                '"health": "http://127.0.0.1:1/bff/info"}]')
        with tempfile.TemporaryDirectory() as d:
            spec = os.path.join(d, "contract.spec.ts")
            open(spec, "w").close()
            r, recorded = self.run_grid(d, spec, stack="solo", transports="rest graphql", stacks=solo)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        rows = [l.split() for l in r.stdout.splitlines() if l.startswith("solo ")]
        self.assertIn(["solo", "graphql", "n/a", "n/a"], rows, r.stdout)
        self.assertIn(["solo", "rest", "ok", "ok"], rows, r.stdout)
        self.assertNotIn("E2E_TRANSPORT=graphql", recorded)

    def test_missing_stack_folder_is_not_run_and_not_a_pass(self):
        with tempfile.TemporaryDirectory() as d:
            spec = os.path.join(d, "contract.spec.ts")
            open(spec, "w").close()
            r, recorded = self.run_grid(d, spec, make_folder=False)
        self.assertEqual(r.returncode, 0, "a missing folder is reported, not a failure")
        self.assertIn("NOT RUN", r.stdout.splitlines()[-2] + r.stdout.splitlines()[-1], r.stdout)
        self.assertIn("WARNING", r.stdout)
        row = [l for l in r.stdout.splitlines() if l.startswith("vite-go ")][0]
        self.assertNotIn("ok", row.split())
        self.assertIsNone(recorded, "nothing may run for a missing folder")

    def test_nextjs_go_lists_only_rest(self):
        import json
        s = {x["name"]: x for x in json.load(open(os.path.join(HERE, "stacks.json")))}
        self.assertEqual(s["nextjs-go"].get("transports"), ["rest"])


if __name__ == "__main__":
    unittest.main()
