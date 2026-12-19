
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
        sha256 = "82fb329c7b54284f6cb004e2f4ee5c8eaf9e185e99653854f847bea56350c7d6",
        strip_prefix = "envoy-90ad5d0e6953730eed9c4c7e7801fd961fd74db3",
        url = "https://github.com/openshift-service-mesh/envoy/archive/90ad5d0e6953730eed9c4c7e7801fd961fd74db3.tar.gz",
        patch_args = ["-p1"],
        patches = [
            "@io_istio_proxy//ossm/patches:use-cmake-from-host.patch",
            ],
    )
