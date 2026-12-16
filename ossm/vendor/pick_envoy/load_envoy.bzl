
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
        sha256 = "32723178a42f2288563950355435cc32f2ad330cd920f13a46e640bd6ec183f2",
        strip_prefix = "envoy-0288aac0996eddb5f1eee753f4078df8cf4aa86c",
        url = "https://github.com/openshift-service-mesh/envoy/archive/0288aac0996eddb5f1eee753f4078df8cf4aa86c.tar.gz",
        patch_args = ["-p1"],
        patches = [
            "@io_istio_proxy//ossm/patches:use-cmake-from-host.patch",
            ],
    )
