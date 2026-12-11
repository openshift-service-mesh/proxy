
load("@bazel_tools//tools/build_defs/repo:http.bzl", "http_archive")

OPENSSL_DISABLED_EXTENSIONS = [
            "envoy.tls.key_providers.cryptomb",
            "envoy.tls.key_providers.qat",
            "envoy.quic.deterministic_connection_id_generator",
            "envoy.quic.crypto_stream.server.quiche",
            "envoy.quic.proof_source.filter_chain",
        ]

def load_envoy():
    http_archive(
        name = "envoy",
        sha256 = "990086691e2aacf092cb591751afc03c8c6280574fc8811bb53b02bbeb25d75f",
        strip_prefix = "envoy-openssl-119b3ce91fce24cd5090150479e386fa6df18cab",
        url = "https://github.com/envoyproxy/envoy-openssl/archive/119b3ce91fce24cd5090150479e386fa6df18cab.tar.gz",
        patch_args = ["-p1"],
        patches = [
            "@io_istio_proxy//ossm/patches:use-cmake-from-host.patch",
            ],
    )
