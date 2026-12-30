"""The package as a whole: what it needs, what it must not do, and that it cannot be published."""

from __future__ import annotations

import importlib
import os
import pathlib
import re
import subprocess
import sys
import unittest

import chabi

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
SOURCE = PACKAGE / "src" / "chabi"

# The public names of each module, as the plan lists them.
PUBLIC = {
    "chabi": (
        "__version__ Codes ChabiError ChabiApiError MfaRequiredError ChabiUnavailableError SignedOutError "
        "TokenError ForbiddenError KeysUnavailableError User Profile DeviceGrant Tokens Authorization "
        "Group Role Invitation InvitationInfo SentInvitation SignUpField Introspection Forwarded MfaEnrollmentRequiredError TotpSetup Request Response Transport"
    ),
    "chabi.pkce": "Pkce create_pkce",
    "chabi.session": "TokenStore MemoryTokenStore SessionApi Session RefreshGate",
    "chabi.client": "PublicClient ConfidentialClient",
    "chabi.verify": "ALGORITHMS Claims Verifier bearer_token",
    "chabi.aio": (
        "AsyncPublicClient AsyncConfidentialClient AsyncSession AsyncRefreshGate AsyncVerifier "
        "AsyncTokenStore AsyncMemoryTokenStore"
    ),
}

# Rule C3, and no log or output of any kind.
FORBIDDEN = (
    "open(",
    "pathlib",
    "shelve",
    "pickle",
    "sqlite3",
    "keyring",
    "print(",
)
# As whole words, so that no form of import or call slips by: `from logging import`,
# `os.getenv`, `from os import environ`.
FORBIDDEN_WORDS = ("logging", "getenv", "environ")


def run(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *arguments],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONPATH": str(PACKAGE / "src")},
    )


class PackageTest(unittest.TestCase):
    def test_the_blocking_modules_do_not_import_httpx(self) -> None:
        done = run(
            "-c",
            "import sys; sys.modules['httpx'] = None\n"
            "import chabi, chabi.client, chabi.session, chabi.verify\n"
            "chabi.verify.Verifier('https://id.example.com', 'app_test')\n"
            "chabi.client.PublicClient('https://id.example.com', 'app_test')\n",
        )
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_the_source_has_no_storage_api(self) -> None:
        files = sorted(SOURCE.rglob("*.py"))
        self.assertGreater(len(files), 10, "the source was not found")
        found = [
            f"{path.name}: {word}"
            for path in files
            for word in FORBIDDEN
            if word in path.read_text(encoding="utf-8")
        ]
        found += [
            f"{path.name}: {word}"
            for path in files
            for word in FORBIDDEN_WORDS
            if re.search(rf"\b{word}\b", path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(found, [])

    def test_the_package_cannot_be_published_by_accident(self) -> None:
        # Read with expressions: tomllib is not in Python 3.10.
        text = (PACKAGE / "pyproject.toml").read_text(encoding="utf-8")

        def one(pattern: str) -> str:
            found = re.findall(pattern, text, re.MULTILINE | re.DOTALL)
            self.assertEqual(len(found), 1, pattern)
            return str(found[0])

        self.assertIn('"Private :: Do Not Upload"', one(r"^classifiers = \[(.*?)\]$"))
        dependencies = re.findall(r'"([^"]*)"', one(r"^dependencies = \[(.*?)\]$"))
        self.assertEqual(len(dependencies), 1)
        self.assertTrue(dependencies[0].startswith("PyJWT[crypto]"), dependencies[0])
        extras = one(r"^\[project\.optional-dependencies\]\n(.*?)(?=^\[)")
        self.assertEqual(re.findall(r"^([\w-]+)\s*=", extras, re.MULTILINE), ["async"])

    def test_the_readme_says_it_is_not_published(self) -> None:
        first = "\n".join((PACKAGE / "README.md").read_text(encoding="utf-8").splitlines()[:10])
        self.assertIn("not published", first)
        self.assertIn("not independently reviewed", first)

    def test_check_version_accepts_the_packages_own_version_and_refuses_another(self) -> None:
        script = str(PACKAGE / "scripts" / "check_version.py")
        own = run(script, f"v{chabi.__version__}")
        self.assertEqual(own.returncode, 0, own.stdout + own.stderr)
        other = run(script, "v9.9.9")
        self.assertEqual(other.returncode, 1, other.stdout + other.stderr)
        self.assertIn("v9.9.9", other.stdout)
        self.assertEqual(other.stdout.count(chabi.__version__), 2, "both versions are shown")

    def test_every_public_name_is_exported_and_typed(self) -> None:
        for module_name, names in PUBLIC.items():
            module = importlib.import_module(module_name)
            for name in names.split():
                with self.subTest(module=module_name, name=name):
                    self.assertTrue(hasattr(module, name))
                    if hasattr(module, "__all__"):
                        self.assertIn(name, module.__all__)
        self.assertTrue((SOURCE / "py.typed").is_file())


if __name__ == "__main__":
    unittest.main()
