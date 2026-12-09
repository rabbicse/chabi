#!/usr/bin/env python3
"""Checks examples/fullstack/CONTRACT.md against Chabi (Python 3 standard library only).

1. Every ```graphql document in the contract is posted to a live Chabi with dummy
   variables and no credentials. A document that validates reaches its resolver and
   fails on the credentials (invalid_client, unauthenticated or invalid_token); one
   that does not validate fails with invalid_query. Anything else fails the check.
2. Every REST route the contract names (`POST /api/v1/...`) is in src/api/openapi.yaml.
3. Every gRPC method (`chabi.v1.Service/Method`) and every message field list
   (`MessageName{field, field}`) the contract names is in the protos.

Usage: check_documents.py [CHABI_URL]   (default http://127.0.0.1:8080)
"""
import json, pathlib, re, sys, urllib.error, urllib.request

root = pathlib.Path(__file__).resolve().parents[4]
contract = (root / "examples/fullstack/CONTRACT.md").read_text()
openapi = (root / "src/api/openapi.yaml").read_text()
protos = "\n".join(p.read_text() for p in sorted((root / "src/transport/grpc/proto/chabi/v1").glob("*.proto")))
base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
failures = []

def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failures.append(what)

docs = re.findall(r"```graphql\n(.*?)```", contract, re.S)
check(len(docs) > 0, f"{len(docs)} GraphQL documents found")
for doc in docs:
    name = re.search(r"^(?:query|mutation) (\w+)", doc, re.M).group(1)
    dummy = {"Int": 1, "Boolean": False}
    variables = {v: dummy.get(t, "x") for v, t in re.findall(r"\$(\w+):\s*(\w+)", doc)}
    req = urllib.request.Request(base + "/graphql", method="POST", headers={"Content-Type": "application/json"},
                                 data=json.dumps({"query": doc, "operationName": name, "variables": variables}).encode())
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            body = json.load(res)
    except urllib.error.HTTPError as e:
        body = json.load(e)
    codes = [e.get("extensions", {}).get("code") for e in body.get("errors") or []]
    check(len(codes) == 1 and codes[0] in ("invalid_client", "unauthenticated", "invalid_token"), f"GraphQL {name}: {codes}")

for method, path in sorted(set(re.findall(r"`(GET|POST|DELETE) (/api/v1/[^`?\s]*)", contract))):
    block = re.search(r"^  " + re.escape(path) + r":\n((?:    .*\n|\n)*)", openapi, re.M)
    check(bool(block) and re.search(r"^    " + method.lower() + ":", block.group(1), re.M) is not None, f"REST {method} {path}")

for service, method in sorted(set(re.findall(r"`chabi\.v1\.(\w+)/(\w+)`", contract))):
    block = re.search(r"^service " + service + r" \{(.*?)^\}", protos, re.S | re.M)
    check(bool(block) and re.search(r"rpc " + method + r"\(", block.group(1)) is not None, f"gRPC {service}/{method}")

for message, fields in sorted(set(re.findall(r"`(\w+)\{([a-z0-9_, ]+)\}`", contract))):
    block = re.search(r"^message " + message + r" \{(.*?)^\}", protos, re.S | re.M)
    missing = [f for f in re.split(r",\s*", fields.strip()) if not (block and re.search(r"\b" + f + r" = \d+;", block.group(1)))]
    check(bool(block) and not missing, f"proto {message}{{{fields}}}" + (f" missing {missing}" if missing else ""))

print(f"\n{len(failures)} failure(s)" if failures else "\nall contract references check out")
sys.exit(1 if failures else 0)
