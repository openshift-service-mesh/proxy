#!/bin/bash
# Copyright Red Hat, Inc. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Regenerate the vendored dependency snapshot under ossm/vendor so that the
# Envoy build works in an offline (air-gapped) environment.
#
# This uses Bazel's native bzlmod vendor mode: `bazel vendor` fetches exactly
# the repos the build analyses into --vendor_dir (no manual per-repo copying like
# the old WORKSPACE-era approach). Host toolchains are excluded via
# ossm/vendor/VENDOR.bazel and regenerated from the host at build time. Marker
# validation is then bypassed with generated --override_repository lines (see the
# bazelrc-vendor step below) so the snapshot is portable across architectures.
#
# Run this from a machine with network access and the OSSM host toolchains
# (clang/LLVM at /usr, host JDK/Go). Commit the resulting ossm/vendor tree.

set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "${ROOT_DIR}"

VENDOR_DIR="ossm/vendor"

# Target architectures to vendor for. Each pulls its arch-specific deps; running
# them in one snapshot lets any of these arches build offline from it.
ARCHES=(x86_64 aarch64 s390x ppc)

# The build target whose transitive deps we vendor.
TARGET="//:envoy"

# Repos referenced only by global `--@repo//:flag` options in Envoy's imported
# .bazelrc (e.g. `build --@librdkafka//:with_ssl=false`). Bazel instantiates
# these at option-parse time, but their targets are not in //:envoy's build
# closure, so `bazel vendor <target>` never captures them -- and then an offline
# build fails loading the option. Vendor them explicitly with `--repo`. Their
# sources are arch-independent, so a single pass covers all arches. Canonical
# repo names (with the trailing `+`) are what `--repo` expects.
EXTRA_REPOS=(
  "@@librdkafka+"
  "@@libsxg+"
)

# Execution-platform (host) prebuilt tools for cross-arch offline builds.
# protoc, protoc-gen-validate and java_tools ship as prebuilt binaries selected
# by the *execution* platform. This snapshot is vendored on an x86_64 host and --config=aarch64 is
# a no-op here (it only sets --define=DUMMY; it does not cross-compile), so the
# arch loop only ever exercises the x86_64 execution platform. The aarch64 host
# variants are therefore never fetched, and an offline build *on an aarch64
# host* fails fetching these tools. Vendor them explicitly by their
# canonical repo names. (Bazel java_tools only ships x86_64 and aarch64 for
# linux; s390x/ppc host builds fall back to building java_tools from source, so
# only aarch64 needs to be captured here.)
CROSS_ARCH_HOST_TOOLS=(
  "@@protobuf++protoc+prebuilt_protoc.linux_aarch_64"
  "@@protobuf++protoc+prebuilt_protoc.linux_ppcle_64"
  "@@protoc-gen-validate++prebuilt+protoc_gen_validate_prebuilt_linux_arm64"
  "@@rules_java++toolchains+remote_java_tools_linux_aarch64"
)

# Target-platform pip wheels for arches other than the vendoring host. v8 pins
# markupsafe, a C-extension package whose wheels are per-arch; our v8 patch (see
# MODULE.bazel) makes its pip.parse resolve both linux_x86_64 and linux_aarch64,
# so the hub *defines* an aarch64 wheel repo. But that repo sits behind a
# platform select() branch that x86_64 analysis never takes, so `bazel vendor
# //:envoy` does not fetch it (it fetches only the host-arch wheel), and an
# offline build on an aarch64 host then fails downloading it. Relying on the
# arch loop to capture it is fragile -- it depends on analysis quirks and has
# silently regressed across upstream merges -- so vendor it explicitly by its
# canonical repo name, like the host tools above. The name embeds markupsafe's
# wheel-hash prefix (ac07bad8); update it if v8 bumps the markupsafe pin.
CROSS_ARCH_PIP_WHEELS=(
  "@@rules_python++pip+v8_python_deps_312_markupsafe_cp312_cp312_manylinux_2_17_aarch64_ac07bad8"
)

echo ">> Wiping stale snapshot (keeping VENDOR.bazel)"
if [ -d "${VENDOR_DIR}" ]; then
  find "${VENDOR_DIR}" -mindepth 1 -maxdepth 1 \
    ! -name VENDOR.bazel -exec rm -rf {} +
fi
mkdir -p "${VENDOR_DIR}"

for arch in "${ARCHES[@]}"; do
  echo ">> Vendoring ${TARGET} for --config=${arch}"
  bazel vendor \
    --config="${arch}" \
    --vendor_dir="${VENDOR_DIR}" \
    "${TARGET}"
done

# On ppc64le/s390x, rules_java builds these tools from source instead of
# selecting the x86_64/aarch64 prebuilts. Vendor their dependency closure
# explicitly on this x86_64 host, including Abseil and rules_java's zlib.
# Use the extension's canonical repo name: @remote_java_tools is not exposed
# in the root module's repository mapping.
echo ">> Vendoring Java tools source dependencies for ppc64le/s390x"
bazel vendor \
  --vendor_dir="${VENDOR_DIR}" \
  @@rules_java++toolchains+remote_java_tools//:ijar_cc_binary \
  @@rules_java++toolchains+remote_java_tools//:singlejar_cc_bin \
  @@rules_java++toolchains+remote_java_tools//:one_version_cc_bin

echo ">> Vendoring option-referenced and cross-arch host-tool repos"
bazel vendor \
  --vendor_dir="${VENDOR_DIR}" \
  "${EXTRA_REPOS[@]/#/--repo=}" \
  "${CROSS_ARCH_HOST_TOOLS[@]/#/--repo=}" \
  "${CROSS_ARCH_PIP_WHEELS[@]/#/--repo=}"

echo ">> Recovering files bazel vendor skipped due to repo .gitignore rules"
# `bazel vendor` does not copy files matched by a repo's own bundled .gitignore
# into --vendor_dir, yet some are real build inputs -- e.g. libevent's
# overlay-provided include/event2/event-config.h, which libevent's .gitignore
# lists because it is normally build-generated. Skipping them leaves the offline
# build with "missing input file". The complete, unfiltered repos live in
# Bazel's external cache, which the vendor dir exposes via the bazel-external
# symlink. Copy back only files present there but missing from the snapshot
# (rsync --ignore-existing overwrites nothing) -- exactly the set bazel skipped.
# Runs before pruning so any recovered test data is still dropped below. Only
# vendored repos (those with a marker) are touched; ignore()'d host-backed repos
# have no marker and are left alone.
CACHE_DIR="${VENDOR_DIR}/bazel-external"
if [ -d "${CACHE_DIR}" ]; then
  for marker in "${VENDOR_DIR}"/@*.marker; do
    [ -e "${marker}" ] || continue
    repo="$(basename "${marker}" .marker)"
    repo="${repo#@}"
    [ -d "${CACHE_DIR}/${repo}" ] && [ -d "${VENDOR_DIR}/${repo}" ] || continue
    rsync -a --ignore-existing "${CACHE_DIR}/${repo}/" "${VENDOR_DIR}/${repo}/"
  done
fi

echo ">> Applying PPC source patches"
# (toolchains-llvm patch is applied at fetch time; see MODULE.bazel.)
for p in \
  v8-maglev-ppc64le.patch
do
  git apply --check "ossm/patches/ppc64le/${p}"
  git apply "ossm/patches/ppc64le/${p}"
done

echo ">> Applying s390x source patches"
for p in ossm/patches/s390x/*.patch; do
  # toolchains-llvm patch is applied at fetch time; see MODULE.bazel.
  if [ "${p##*/}" = "toolchains-llvm-s390x.patch" ]; then continue; fi
  git apply --check "${p}"
  git apply "${p}"
done

echo ">> Applying OSSM source patches to the vendored Envoy tree"
# Patch the freshly vendored Envoy sources in place. This is done here as a
# post-vendor tree edit rather than via an archive_override `patches` attribute
# in MODULE.bazel: adding `patches` changes envoy+'s vendor marker, and x86_64
# offline builds validate envoy+ by its marker (envoy+ is a bzlmod module, so it
# cannot use the --override_repository marker-bypass the other repos get -- see
# the override-generation step below), so a changed marker triggers a network
# re-fetch and breaks the air-gapped build. Vendor mode validates repos by their
# marker, not by file contents (the same reason the pruning below is safe), so
# editing the extracted tree in place is correct and leaves the marker intact.
#
#   openssl-prefixer-host-libstdcxx.patch: the compat/openssl prefixer sources
#   libstdc++ headers and static runtime from hermetic GCC repositories, which
#   only support x86_64 and aarch64. OSSM builds this
#   exec-config tool with the host toolchain (@llvm_host), which already provides a
#   full host libstdc++ for the build arch, so the patch drops that plumbing and
#   uses the host toolchain's libstdc++ (-stdlib=libstdc++) instead.
ENVOY_PATCHES=(
  "openssl-prefixer-host-libstdcxx.patch"
)
for p in "${ENVOY_PATCHES[@]}"; do
  echo "   applying ${p}"
  patch --batch --fuzz=0 -p1 -d "${VENDOR_DIR}/envoy+" < "ossm/patches/${p}"
done

echo ">> Dropping the orphaned hermetic GCC runtime (unused after the prefixer patch)"
# The openssl-prefixer patch above makes the prefixer link the *host* toolchain's
# libstdc++ instead of envoy_toolshed's downloaded hermetic GCC runtime repo
# (@gcc_runtime_linux_x86_64), which was that repo's only consumer. `bazel vendor`
# still captured it (it ran against the pristine prefixer, before the patch), but
# nothing in the //:envoy build graph references it now -- it is ~467MB of dead
# weight. Delete the repo and its marker, which must happen before the
# --override_repository generation step below so no override line is emitted for
# it. This is safe *because* it is unreferenced: deleting a repo that the build
# still used would instead make Bazel try to re-fetch it (hence the whole-repo
# deletions warned against under pruning). The glob also covers other-arch
# variants if a future vendoring pass captures them.
find "${VENDOR_DIR}" -maxdepth 1 \
  \( -name '*gcc_runtime*' -o -name '@*gcc_runtime*.marker' \) \
  -exec rm -rf {} +

echo ">> Pruning content the //:envoy build never compiles (tests/docs/fixtures)"
# Upstream test suites, fuzz corpora, docs, and dev-container assets are not
# build inputs for //:envoy, so dropping them shrinks the committed snapshot
# substantially (~0.5GB). Vendor mode validates a repo by its marker (the repo
# rule + attributes), not by file contents, so removing extracted files does not
# trigger a re-fetch. Whole *unused repos* (e.g. the gazelle Go caches) are
# excluded via ossm/vendor/VENDOR.bazel ignore() instead -- deleting a whole
# vendored repo dir here would just make Bazel try to re-fetch it.
PRUNE_PATHS=(
  "boringssl-source+/third_party/wycheproof_testvectors"
  "boringssl-source+/fuzz"
  "boringssl-source+/pki/testdata"
  "wasmtime+/tests"
  "grpc+/doc"
  "grpc+/test"
  "envoy+/test"
  "envoy+/docs"
  "envoy+/mobile"
  "envoy+/.devcontainer"
)
for p in "${PRUNE_PATHS[@]}"; do
  rm -rf "${VENDOR_DIR:?}/${p}"
done
# BoringSSL scatters test data under crypto/**/test (no BUILD files there).
find "${VENDOR_DIR}/boringssl-source+/crypto" -depth -type d -name test \
  -exec rm -rf {} + 2>/dev/null || true

echo ">> Stripping Python bytecode caches"
# rules_python symlinks __pycache__ dirs to a writable location; those absolute
# symlinks are build-time junk (bytecode is regenerated) and must not be
# committed. Drop them along with any stray .pyc files.
find "${VENDOR_DIR}" -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
find "${VENDOR_DIR}" -name '*.pyc' -delete 2>/dev/null || true

echo ">> Stripping nested .gitignore files so git commits the whole snapshot"
# Vendored source trees carry their upstream .gitignore files, and `git add`
# honors those nested rules -- silently dropping vendored build inputs that match
# them (this is the other half of the event-config.h problem above). The files
# have no meaning in a committed snapshot (Bazel validates vendored repos by
# their marker, not by a file listing), so remove them. find does not descend
# the bazel-external symlink, so the cache is left untouched.
find "${VENDOR_DIR}" -name .gitignore -delete 2>/dev/null || true

echo ">> Generating --override_repository entries for the vendored repos"
# Bazel 8.8.0 made vendor markers architecture-non-portable: a marker stores a
# hash of the repo's recorded inputs that, for most repos, now differs between
# the x86_64 host this snapshot is vendored on and a real aarch64/s390x/ppc build
# host. On those hosts Bazel judges the vendored repo "out-of-date" and falls
# back to re-fetching it from the network -- which fails in an air-gapped build
# (Unknown host: github.com). (Under Bazel 8.7.0 the markers were arch-portable
# and only the Go deps needed this treatment; the 8.8.0 bump in the upstream
# Envoy sync regressed it. Bazel exposes no way to see which marker input changed
# -- see bazelbuild/bazel#23243 -- and no single flag pins it, so we bypass
# marker validation wholesale.)
#
# --override_repository points a repo at its vendored path directly: the repo
# rule never runs, the marker is never checked, and nothing is fetched. The
# repos' sources are arch-independent (per-arch prebuilts such as protoc and
# java_tools are vendored under distinct arch-tagged repo names, so each arch
# still resolves its own copy), so freezing the x86-vendored tree is correct on
# every arch. We emit one `common` override per vendored repo into a bazelrc that
# ossm/bazelrc try-imports.
#
# Skipped (NOT overridden):
#   * envoy+/envoy_api+ -- bzlmod archive modules; module resolution reads their
#     own MODULE.bazel, which --override_repository cannot redirect. They are
#     handled by --override_module in ossm/bazelrc instead.
#   * rules_go++go_sdk+* and gazelle++non_module_deps+* -- the Go toolchain config
#     and the compiled fetch_repo/gazelle tool binaries. These are host/arch-
#     specific and regenerate (or rebuild) from the host Go SDK at build time,
#     offline, on any arch; overriding them would freeze this host's x86 copy and
#     break the other arches.
OVERRIDES_FILE="${VENDOR_DIR}/bazelrc-vendor"
{
  echo "# Generated by ossm/scripts/update-deps.sh -- do not edit by hand."
  echo "# See the same-named step in that script for the rationale."
  for marker in "${VENDOR_DIR}"/@*.marker; do
    [ -e "${marker}" ] || continue
    repo="$(basename "${marker}" .marker)"
    repo="${repo#@}"
    case "${repo}" in
      envoy+|envoy_api+|rules_go++go_sdk+*|gazelle++non_module_deps+*) continue;;
    esac
    [ -d "${VENDOR_DIR}/${repo}" ] || continue
    echo "common --override_repository=${repo}=%workspace%/${VENDOR_DIR}/${repo}"
  done
} > "${OVERRIDES_FILE}"

echo ">> Checking for absolute symlinks that escaped into the snapshot"
# Any remaining absolute symlink pointing outside the workspace means a
# host-backed repo was vendored instead of ignored; add it to VENDOR.bazel.
# bazel-external is a generated symlink into the output base (gitignored).
#
# This is a hard failure, not a warning: such symlinks bake this machine's
# host paths into the committed snapshot and, worse, the downstream Konflux
# git-clone step runs a symlink-safety check that rejects any symlink pointing
# outside the repo -- so committing one breaks the downstream build at clone
# time. (This has happened: an upstream bump renamed the host local_runtime
# python repo's canonical name, silently invalidating its ignore() entry.)
strays="$(find "${VENDOR_DIR}" -type l -lname '/*' \
  ! -path "${VENDOR_DIR}/bazel-external" 2>/dev/null || true)"
if [ -n "${strays}" ]; then
  echo "ERROR: host-path symlinks found in the vendor snapshot:" >&2
  echo "${strays}" >&2
  echo "Add the owning repos to ${VENDOR_DIR}/VENDOR.bazel via ignore()," >&2
  echo "then re-run this script. Refusing to produce a broken snapshot." >&2
  exit 1
fi

echo ">> Done. Review and commit ${VENDOR_DIR}."
