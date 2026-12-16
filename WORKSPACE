# Copyright 2016 Google Inc. All Rights Reserved.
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
################################################################################
#
workspace(name = "io_istio_proxy")

load("//bazel:repositories.bzl", "define_envoy_implementation")

# Use OpenSSL from the system rather than vendoring it
new_local_repository(
    name = "openssl",
    path = "/usr/lib64/",
    build_file = "//:openssl.BUILD"
)

# 1. Determine SHA256 `wget https://github.com/envoyproxy/envoy/archive/$COMMIT.tar.gz && sha256sum $COMMIT.tar.gz`
# 2. Update .bazelversion, envoy.bazelrc and .bazelrc if needed.
#
# Commit date: 12/16/26
ENVOY_SHA = "eb0a95ba450a3e29a9a8e75f672e2c294493eea2"

ENVOY_SHA256 = "2167290c62a6355cb7e329ca1d48033ef009d6e588b4dddccbc407199b47fed3"

ENVOY_ORG = "envoyproxy"

ENVOY_REPO = "envoy"

# Since we include the OpenSSL variant of Envoy from openshift-service-mesh/envoy, and not envoy,
# we are only interested in OPENSSL_ENVOY_SHA(256)?. and not in ENVOY_SHA(256)?. The latter may be
# incorrect or outdated, and that's not an issue.
OPENSSL_ENVOY_SHA = "0288aac0996eddb5f1eee753f4078df8cf4aa86c"
OPENSSL_ENVOY_SHA256 = "32723178a42f2288563950355435cc32f2ad330cd920f13a46e640bd6ec183f2"
OPENSSL_ENVOY_ORG = "openshift-service-mesh"
OPENSSL_ENVOY_REPO = "envoy"

boringssl = {
    "sha": ENVOY_SHA,
    "sha256": ENVOY_SHA256,
    "org": ENVOY_ORG,
    "repo": ENVOY_REPO,
}

openssl = {
    "sha": OPENSSL_ENVOY_SHA,
    "sha256": OPENSSL_ENVOY_SHA256,
    "org": OPENSSL_ENVOY_ORG,
    "repo": OPENSSL_ENVOY_REPO,
}

# To override with local envoy, just pass `--override_repository=envoy=/PATH/TO/ENVOY` to Bazel or
# persist the option in `user.bazelrc`.

define_envoy_implementation(name="pick_envoy", boringssl=boringssl, openssl=openssl)
load("@pick_envoy//:load_envoy.bzl", "load_envoy")
load_envoy()

load("@envoy//bazel:api_binding.bzl", "envoy_api_binding")

local_repository(
    name = "envoy_build_config",
    # Relative paths are also supported.
    path = "bazel/extension_config",
)

envoy_api_binding()

load("@envoy//bazel:api_repositories.bzl", "envoy_api_dependencies")

envoy_api_dependencies()

load("@envoy//bazel:repositories.bzl", "envoy_dependencies")

envoy_dependencies()

load("@envoy//bazel:repositories_extra.bzl", "envoy_dependencies_extra")

envoy_dependencies_extra(ignore_root_user_error = True)

load("@envoy//bazel:python_dependencies.bzl", "envoy_python_dependencies")

envoy_python_dependencies()

load("@base_pip3//:requirements.bzl", "install_deps")

install_deps()

load("@envoy//bazel:dependency_imports.bzl", "envoy_dependency_imports")

envoy_dependency_imports(go_version = "host")
