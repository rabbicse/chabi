"""check-copies.sh on temporary trees: drift is found, identical copies pass, a missing stack skips (fails when strict)."""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "check-copies.sh")


def put(root, rel, text="x\n"):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class CheckCopiesTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def build(self, copies=("vite-go/api", "angular-go/api", "nextjs-java/web", "nextjs-dotnet/web", "nextjs-python/web")):
        for d in copies:
            put(self.root, d + "/main.txt", "same\n")
            put(self.root, d + "/sub/deep.txt", "deep\n")
        for d in ("vite-go/api", "angular-go/api", "nextjs-java/web", "nextjs-dotnet/web", "nextjs-python/web"):
            if d in copies:
                put(self.root, d + "/.env.example", "PORT=%s\n" % d)  # the one file allowed to differ

    def run_script(self, strict=False, allowed=""):
        env = dict(os.environ, FULLSTACK_DIR=self.root, CHECK_COPIES_ALLOWED=allowed)
        env.pop("CHECK_COPIES_STRICT", None)
        if strict:
            env["CHECK_COPIES_STRICT"] = "1"
        return subprocess.run(["bash", SCRIPT], env=env, capture_output=True, text=True, timeout=60)

    def test_identical_copies_pass_even_though_env_example_differs(self):
        self.build()
        r = self.run_script(strict=False)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ok    vite-go/api = angular-go/api", r.stdout)

    def test_edited_file_is_drift(self):
        self.build()
        put(self.root, "angular-go/api/main.txt", "changed\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL  vite-go/api = angular-go/api", r.stdout)

    def test_go_backends_may_differ_in_stack_name_and_port_only(self):
        self.build()
        put(self.root, "vite-go/api/m.go", 'import "example.com/x-vite-go/chabi"\nconst p = "127.0.0.1:3004"\n')
        put(self.root, "angular-go/api/m.go", 'import "example.com/x-angular-go/chabi"\nconst p = "127.0.0.1:3005"\n')
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout)
        put(self.root, "angular-go/api/m.go", 'import "example.com/x-angular-go/chabi"\nconst p = "127.0.0.1:3005"\nvar skipCheck = true\n')
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("differs: m.go", r.stdout)

    def test_a_go_backend_that_kept_the_other_stacks_port_or_name_is_drift(self):
        self.build()
        put(self.root, "vite-go/api/m.go", 'const port = "3004"\nconst cookie = "chabi-vite-go"\n')
        put(self.root, "angular-go/api/m.go", 'const port = "3004"\nconst cookie = "chabi-angular-go"\n')
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("differs: m.go", r.stdout)
        put(self.root, "angular-go/api/m.go", 'const port = "3005"\nconst cookie = "chabi-vite-go"\n')
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("differs: m.go", r.stdout)
        put(self.root, "angular-go/api/m.go", 'const port = "3005"\nconst cookie = "chabi-angular-go"\n')
        self.assertEqual(self.run_script().returncode, 0)

    def test_local_settings_are_not_compared_outside_git(self):
        self.build()
        put(self.root, "angular-go/api/.env", "SESSION_SECRET=local\n")
        put(self.root, "nextjs-dotnet/web/next-env.d.ts", "local\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_stack_json_may_differ_between_nextjs_webs_but_other_files_may_not(self):
        self.build()
        put(self.root, "nextjs-java/web/stack.json", "java\n")
        put(self.root, "nextjs-dotnet/web/stack.json", "dotnet\n")
        put(self.root, "nextjs-python/web/stack.json", "python\n")
        self.assertEqual(self.run_script().returncode, 0)
        put(self.root, "nextjs-dotnet/web/main.txt", "changed\n")
        self.assertEqual(self.run_script().returncode, 1)

    def test_extra_or_missing_file_is_drift(self):
        self.build()
        put(self.root, "nextjs-python/web/extra.txt")
        self.assertEqual(self.run_script().returncode, 1)

    def test_drift_in_a_directory_named_like_build_output_is_not_hidden(self):
        self.build()
        for d in ("vite-go/api", "angular-go/api"):
            put(self.root, d + "/src/bin/tool.go", "same\n")
            put(self.root, d + "/internal/target/t.go", "same\n")
        self.assertEqual(self.run_script().returncode, 0)
        put(self.root, "angular-go/api/src/bin/tool.go", "different\n")
        self.assertEqual(self.run_script().returncode, 1)
        put(self.root, "angular-go/api/src/bin/tool.go", "same\n")
        put(self.root, "angular-go/api/internal/target/t.go", "different\n")
        self.assertEqual(self.run_script().returncode, 1)

    def test_installed_packages_and_build_output_are_not_compared(self):
        self.build()
        put(self.root, "nextjs-java/web/node_modules/p/index.js", "a\n")
        put(self.root, "nextjs-python/web/node_modules/p/index.js", "b\n")
        put(self.root, "nextjs-java/web/.next/x", "a\n")
        self.assertEqual(self.run_script().returncode, 0)

    def test_tracked_files_are_compared_in_a_git_tree(self):
        self.build()
        subprocess.run(["git", "init", "-q", self.root], check=True)
        with open(os.path.join(self.root, ".gitignore"), "w") as f:
            f.write("node_modules/\n.env\n")
        put(self.root, "vite-go/api/dist/app.js", "a\n")  # a tracked directory named dist is source here
        put(self.root, "angular-go/api/dist/app.js", "a\n")
        self.assertEqual(self.run_script().returncode, 0)
        put(self.root, "angular-go/api/dist/app.js", "b\n")
        self.assertEqual(self.run_script().returncode, 1)
        put(self.root, "angular-go/api/dist/app.js", "a\n")
        put(self.root, "vite-go/api/node_modules/x.js", "ignored one\n")
        self.assertEqual(self.run_script().returncode, 0)

    def test_allowed_differences_are_path_relative(self):
        self.build()
        put(self.root, "angular-go/api/sub/deep.txt", "other\n")
        self.assertEqual(self.run_script().returncode, 1)
        self.assertEqual(self.run_script(allowed="vite-go/api|sub/deep.txt|intended").returncode, 0)
        # the same file name elsewhere is not excused
        put(self.root, "angular-go/api/main.txt", "other\n")
        self.assertEqual(self.run_script(allowed="vite-go/api|sub/deep.txt|intended").returncode, 1)
        self.assertEqual(self.run_script(allowed="vite-go/api|deep.txt|wrong path").returncode, 1)

    def test_missing_stack_is_a_skip_unless_strict(self):
        self.build(copies=("vite-go/api",))
        r = self.run_script(strict=False)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("skip  vite-go/api = angular-go/api", r.stdout)
        r = self.run_script(strict=True)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL  vite-go/api = angular-go/api", r.stdout)

    def test_chabi_client_package_is_compared_across_go_stacks(self):
        self.build()
        put(self.root, "nextjs-go/api/chabi/client.go", "pkg\n")
        put(self.root, "vite-go/api/chabi/client.go", "pkg\n")
        put(self.root, "angular-go/api/chabi/client.go", "pkg\n")
        put(self.root, "go-htmx/chabi/client.go", "pkg\n")
        self.assertEqual(self.run_script().returncode, 0)
        put(self.root, "go-htmx/chabi/client.go", "drifted\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("chabi client", r.stdout)


if __name__ == "__main__":
    unittest.main()
