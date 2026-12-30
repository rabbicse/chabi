"""Builds the wheel, installs it without the ``async`` extra in a new environment, and checks what came out.

    python scripts/wheel_check.py

Needs ``build``, and a package index for the new environments. Publishes nothing.
"""

import email
import os
import pathlib
import subprocess
import sys
import tempfile
import venv
import zipfile

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
CLASSIFIER = "Private :: Do Not Upload"

# Runs in the new environment, where only the wheel and what it depends on are installed.
INSTALLED = """
import importlib.metadata
import importlib.util
import sys

import chabi, chabi.client, chabi.pkce, chabi.session, chabi.verify

assert chabi.__file__.startswith(sys.prefix), "not the installed package"
assert chabi.Codes.MFA_REQUIRED == "mfa_required"
assert chabi.client.PublicClient.__name__ == "PublicClient"
assert chabi.session.Session.__name__ == "Session"
assert chabi.verify.ALGORITHMS == ("RS256", "RS384", "RS512")
assert chabi.pkce.create_pkce().method == "S256"
installed = importlib.metadata.version("chabi-sdk")
assert installed == chabi.__version__, f"the metadata says {installed}, the package {chabi.__version__}"
assert importlib.util.find_spec("httpx") is None, "httpx is installed without the async extra"
try:
    import chabi.aio
except ImportError as error:
    assert str(error) == "chabi.aio needs httpx: install the async extra of chabi-sdk", str(error)
else:
    raise AssertionError("chabi.aio was imported without httpx")
"""


def check(condition, what):
    if not condition:
        sys.exit(f"wheel_check: {what}")


def run(*command):
    environment = {name: value for name, value in os.environ.items() if name != "PYTHONPATH"}
    done = subprocess.run(command, env=environment, capture_output=True, text=True)
    check(done.returncode == 0, f"{' '.join(command[1:4])} failed\n{done.stdout}{done.stderr}")


def check_contents(wheel):
    with zipfile.ZipFile(wheel) as archive:
        names = [name for name in archive.namelist() if not name.endswith("/")]
        metadata = [name for name in names if name.startswith("chabi_sdk-") and name.endswith(".dist-info/METADATA")]
        check(len(metadata) == 1, "the wheel has no single METADATA")
        info = metadata[0].rsplit("/", 1)[0] + "/"
        code = {name for name in names if name.startswith("chabi/")}
        other = [name for name in names if name not in code and not name.startswith(info)]
        check(not other, f"the wheel holds more than the package and its metadata: {other}")
        source = PACKAGE / "src"
        expected = {
            path.relative_to(source).as_posix()
            for path in (source / "chabi").rglob("*")
            if path.is_file() and "__pycache__" not in path.parts
        }
        check("chabi/py.typed" in code, "the wheel has no chabi/py.typed")
        check(code == expected, f"the wheel and src/chabi differ: {sorted(code ^ expected)}")
        classifiers = email.message_from_bytes(archive.read(metadata[0])).get_all("Classifier", [])
        check(CLASSIFIER in classifiers, f"the metadata lacks the classifier {CLASSIFIER}")


def main():
    with tempfile.TemporaryDirectory() as temporary:
        dist = os.path.join(temporary, "dist")
        run(sys.executable, "-m", "build", "--outdir", dist, str(PACKAGE))
        wheels = list(pathlib.Path(dist).glob("*.whl"))
        check(len(wheels) == 1, "the build did not make one wheel")
        check_contents(wheels[0])

        environment = os.path.join(temporary, "venv")
        venv.EnvBuilder(with_pip=True).create(environment)
        scripts = "Scripts" if os.name == "nt" else "bin"
        python = os.path.join(environment, scripts, "python")
        run(python, "-m", "pip", "install", "--quiet", str(wheels[0]))
        run(python, "-I", "-c", INSTALLED)
    print(f"wheel_check: {wheels[0].name} is as it should be")


if __name__ == "__main__":
    main()
