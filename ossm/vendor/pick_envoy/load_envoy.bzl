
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
        sha256 = "3f3a53a776f3e91390c2fa5439223dc637778ace458ae3cb7fe4e9c7cad81537",
        strip_prefix = "envoy-75c8137a0fdb065839515c423d6ed15ca29afe92",
        url = "https://github.com/openshift-service-mesh/envoy/archive/75c8137a0fdb065839515c423d6ed15ca29afe92.tar.gz",
        patch_args = ["-p1"],
        patches = [
            "@io_istio_proxy//ossm/patches:use-cmake-from-host.patch",
            ],
    )
