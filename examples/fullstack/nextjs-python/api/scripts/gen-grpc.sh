#!/usr/bin/env bash
# Regenerates the gRPC stubs in app/gen from Chabi's protos
# (src/transport/grpc/proto), with the pinned grpcio-tools of requirements-dev.txt.
# The output is committed; CI reruns this and fails when `git diff --exit-code app/gen`
# shows a difference.
set -euo pipefail

api="$(cd "$(dirname "$0")/.." && pwd)"
proto="$(cd "$api/../../../../src/transport/grpc/proto" && pwd)"
out="$api/app/gen"

rm -rf "$out/chabi"
mkdir -p "$out"
cd "$api"
python -m grpc_tools.protoc \
  -I "$proto" \
  --python_out="$out" \
  --grpc_python_out="$out" \
  chabi/v1/types.proto chabi/v1/auth.proto chabi/v1/account.proto
echo "generated $(find "$out/chabi" -name '*.py' | wc -l | tr -d ' ') files in app/gen/chabi/v1"
