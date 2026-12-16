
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
        sha256 = "655836e0721232c402045dfa853973b266b82b4c39c9de5b33069428aa62035c",
        strip_prefix = "envoy-4658affaf80cdfb9f1d372c72580bd3abda4f1a6",
        url = "https://github.com/openshift-service-mesh/envoy/archive/4658affaf80cdfb9f1d372c72580bd3abda4f1a6.tar.gz",
        patch_args = ["-p1"],
        patches = [
            "@io_istio_proxy//ossm/patches:use-cmake-from-host.patch",
            ],
    )
