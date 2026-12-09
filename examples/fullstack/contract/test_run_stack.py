"""run-stack.sh: the stacks.json parsing, for every stack (RUN_STACK_DRY=1 prints it and starts nothing)."""
import json
import os
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
STACKS = json.load(open(os.path.join(HERE, "stacks.json")))


def dry(*args):
    env = dict(os.environ, RUN_STACK_DRY="1", RUN_STACK_DIR="/nonexistent/never-created")
    return subprocess.run(["bash", os.path.join(HERE, "run-stack.sh"), *args], env=env, capture_output=True, text=True, timeout=30)


class RunStackDryTest(unittest.TestCase):
    def test_every_stack_parses_including_those_without_a_web_command(self):
        self.assertTrue(any(s["start"]["web"] is None for s in STACKS), "the fixture needs a stack with web null")
        for s in STACKS:
            r = dry(s["name"], "rest")
            self.assertEqual(r.returncode, 0, (s["name"], r.stdout, r.stderr))
            lines = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
            self.assertEqual(lines["health"], s["health"], s["name"])
            self.assertEqual(lines["api"], s["start"]["api"], s["name"])
            self.assertEqual(lines["web"], s["start"]["web"] or "", s["name"])
            self.assertEqual(lines["grpc_target"], "127.0.0.1:8091", "the backend dials the counting proxy, not Chabi's gRPC port")
            self.assertEqual(lines["trust_proxy_headers"], "false")

    def test_unknown_stack_and_bad_transport_fail(self):
        self.assertNotEqual(dry("no-such-stack", "rest").returncode, 0)
        self.assertNotEqual(dry("vite-go", "soap").returncode, 0)
        self.assertNotEqual(dry("vite-go").returncode, 0)


if __name__ == "__main__":
    unittest.main()
