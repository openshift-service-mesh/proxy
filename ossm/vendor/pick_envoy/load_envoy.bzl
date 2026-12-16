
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
        sha256 = "f872d18322dbc00461c2781a7b4f257a34dbe6f7c2e6872864dc216f034226ee",
        strip_prefix = "envoy-e218847739e4f8e4f94fd88657e902fc3c0f2551",
        url = "https://github.com/openshift-service-mesh/envoy/archive/e218847739e4f8e4f94fd88657e902fc3c0f2551.tar.gz",
        patch_args = ["-p1"],
        patches = [
            "@io_istio_proxy//ossm/patches:use-cmake-from-host.patch",
            ],
    )
