"""run-stack.sh: the stacks.json parsing, for every stack (RUN_STACK_DRY=1 prints it and starts nothing),
and stop, which must end every process a part started and nothing else."""
import json
import os
import signal
import time
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
STACKS = json.load(open(os.path.join(HERE, "stacks.json")))


def dry(*args, script=os.path.join(HERE, "run-stack.sh")):
    env = dict(os.environ, RUN_STACK_DRY="1", RUN_STACK_DIR="/nonexistent/never-created")
    return subprocess.run(["bash", script, *args], env=env, capture_output=True, text=True, timeout=30)


class RunStackDryTest(unittest.TestCase):
    def test_every_stack_parses_including_those_without_a_web_command(self):
        self.assertTrue(any(s["start"]["web"] is None for s in STACKS), "the fixture needs a stack with web null")
        for s in STACKS:
            r = dry(s["name"], "rest")
            self.assertEqual(r.returncode, 0, (s["name"], r.stdout, r.stderr))
            lines = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
            self.assertEqual(lines["health"], s["health"] if s["start"]["web"] else s["api_health"], s["name"])
            self.assertEqual(lines["api_health"], s["api_health"], s["name"])
            self.assertEqual(lines["configure"], s.get("configure", "api/configure.sh"), s["name"])
            self.assertEqual(lines["api"], s["start"]["api"], s["name"])
            self.assertEqual(lines["web"], s["start"]["web"] or "", s["name"])
            self.assertEqual(lines["grpc_target"], "127.0.0.1:8091", "the backend dials the counting proxy, not Chabi's gRPC port")
            self.assertEqual(lines["trust_proxy_headers"], "false")

    def test_configure_script_is_where_each_stack_keeps_it(self):
        stacks_dir = os.path.join(HERE, "..")
        for s in STACKS:
            d = os.path.join(stacks_dir, s["name"])
            if os.path.isdir(d):  # stacks not built yet have no directory
                self.assertTrue(os.access(os.path.join(d, s.get("configure", "api/configure.sh")), os.X_OK), s["name"])

    def test_stacks_without_a_web_part_are_checked_on_the_api_port(self):
        for s in STACKS:
            if s["start"]["web"] is None:
                self.assertEqual(s["health"], s["api_health"], s["name"])

    def test_python_starts_with_app_main(self):
        py = next(s for s in STACKS if s["name"] == "nextjs-python")
        self.assertIn("python3 -m app.main", py["start"]["api"])

    def test_unsupported_transport_is_refused_clearly(self):
        # A copy of the script next to a stacks.json with a REST-only stack.
        with tempfile.TemporaryDirectory() as tmp:
            contract = os.path.join(tmp, "examples", "fullstack", "contract")
            os.makedirs(contract)
            shutil.copy(os.path.join(HERE, "run-stack.sh"), contract)
            only_rest = dict(next(s for s in STACKS if s["name"] == "vite-go"), name="rest-only", transports=["rest"])
            with open(os.path.join(contract, "stacks.json"), "w") as f:
                json.dump([only_rest], f)
            script = os.path.join(contract, "run-stack.sh")
            r = dry("rest-only", "graphql", script=script)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("supports only: rest", r.stderr)
            self.assertEqual(dry("rest-only", "rest", script=script).returncode, 0)

    def test_vite_go_runs_on_every_transport(self):
        for t in ("rest", "graphql", "grpc"):
            r = dry("vite-go", t)
            self.assertEqual(r.returncode, 0, (t, r.stderr))
            self.assertIn("transport=" + t, r.stdout)

    def test_unknown_stack_and_bad_transport_fail(self):
        self.assertNotEqual(dry("no-such-stack", "rest").returncode, 0)
        self.assertNotEqual(dry("vite-go", "soap").returncode, 0)
        self.assertNotEqual(dry("vite-go").returncode, 0)


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()
    except OSError:
        return subprocess.run(["sysctl", "-n", "kern.boottime"], capture_output=True, text=True).stdout.strip()


def started_at(pid):
    return subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()


def group(pgid):
    out = subprocess.run(["ps", "-A", "-o", "pid=,pgid=,stat="], capture_output=True, text=True).stdout
    return [int(l.split()[0]) for l in out.splitlines() if int(l.split()[1]) == pgid and not l.split()[2].startswith("Z")]


class RunStackStopTest(unittest.TestCase):
    """A part is a process tree, like npm -> sh -> next-server: stop must end all of it."""

    def setUp(self):
        self.state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.state, True)
        self.leaders = []

    def tearDown(self):
        for g in self.leaders:
            try:
                os.killpg(g, signal.SIGKILL)
            except OSError:
                pass

    def spawn_tree(self):
        # A session leader (not our child, so init reaps it) whose grandchild holds on:
        # leader bash -> bash -> sleep. Killing only the leader's children leaves the sleep.
        out = subprocess.run(
            ["bash", "-c", "python3 -c 'import os, sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' "
             "bash -c 'bash -c \"sleep 300 & wait\" & wait' > /dev/null 2>&1 & echo $!"],
            capture_output=True, text=True, timeout=10).stdout
        leader = int(out.strip())
        self.leaders.append(leader)
        for _ in range(50):
            if len(group(leader)) >= 3:
                break
            time.sleep(0.1)
        self.assertGreaterEqual(len(group(leader)), 3, "the tree did not start")
        return leader

    def write_pids(self, lines, boot=None):
        with open(os.path.join(self.state, "pids"), "w") as f:
            f.write("boot %s\n" % (boot or boot_id()))
            for line in lines:
                f.write(line + "\n")

    def stop(self):
        env = dict(os.environ, RUN_STACK_DIR=self.state)
        return subprocess.run(["bash", os.path.join(HERE, "run-stack.sh"), "stop"], env=env,
                              capture_output=True, text=True, timeout=60)

    def gone(self, leader):
        for _ in range(30):
            if not group(leader):
                return True
            time.sleep(0.1)
        return False

    def test_stop_ends_every_process_of_each_part(self):
        api, web = self.spawn_tree(), self.spawn_tree()
        self.write_pids(["api %d %s" % (api, started_at(api)), "web %d %s" % (web, started_at(web))])
        r = self.stop()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.gone(api), "processes of the api part survived: %s" % group(api))
        self.assertTrue(self.gone(web), "processes of the web part survived: %s" % group(web))
        self.assertFalse(os.path.exists(os.path.join(self.state, "pids")))

    def test_a_reused_pid_is_not_signalled(self):
        other = self.spawn_tree()
        self.write_pids(["api %d Mon Jan  1 00:00:00 2001" % other])
        self.assertEqual(self.stop().returncode, 0)
        time.sleep(0.5)
        self.assertGreaterEqual(len(group(other)), 3, "a process the script did not start was signalled")

    def test_a_pids_file_from_another_boot_signals_nothing(self):
        other = self.spawn_tree()
        self.write_pids(["api %d %s" % (other, started_at(other))], boot="another-boot")
        r = self.stop()
        self.assertEqual(r.returncode, 0)
        self.assertIn("another boot", r.stderr)
        time.sleep(0.5)
        self.assertGreaterEqual(len(group(other)), 3)


if __name__ == "__main__":
    unittest.main()
