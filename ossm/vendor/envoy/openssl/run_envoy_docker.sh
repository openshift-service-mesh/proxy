#!/bin/bash

set -x
set -euo pipefail

# Change to the top dir
cd "$(dirname "$0")/.."

# Tell the upstream run_envoy_docker.sh script to use our builder image
# (upstream image + preinstalled OpenSSL 3.x; the upstream default ships
# OpenSSL 1.1.1f, which the compat layer rejects). The same pinned image is
# used by the Testing Farm CI via plans/build.sh.
ENVOY_BUILD_IMAGE="$(cat openssl/builder-image)"
export ENVOY_BUILD_IMAGE

# Hand off to the upstream run_envoy_docker.sh script
exec ./ci/run_envoy_docker.sh "$@"
