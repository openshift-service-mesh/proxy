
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
        sha256 = "c6595a8ba50305826dc91e38c0c70ccd3ec0b68089650d9c0011e7fe5bbfe4fd",
        strip_prefix = "envoy-openssl-bbf91bbc72ea48cca73f11c1c3e3578e1c79dbc4",
        url = "https://github.com/envoyproxy/envoy-openssl/archive/bbf91bbc72ea48cca73f11c1c3e3578e1c79dbc4.tar.gz",
        patch_args = ["-p1"],
        patches = [
            "@io_istio_proxy//ossm/patches:use-cmake-from-host.patch",
            ],
    )
