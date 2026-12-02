load(":remote_emscripten_repository.bzl", "remote_emscripten_repository")
load(":revisions.bzl", "EMSCRIPTEN_TAGS")

# The Node.js release that the toolchains run Emscripten's JS tools with. Only
# the node binary is used: it is extracted in a build action.
NODE_VERSION = "20.18.0"
NODE_SHA256 = {
    "darwin-arm64": "678e062bdae3824aa997bd469580a4dda48fd51f61d3679b6ba06352e6cef38f",
    "darwin-x64": "63e150a3bb4f31743257d8597262c6b5f0a2356e7c42002e29d5f7d1bf161f08",
    "linux-arm64": "a9ce85675ba33f00527f6234d90000946c0936fb4fca605f1891bb5f4fe6fb0a",
    "linux-x64": "4543670b589593f8fa5f106111fd5139081da42bb165a9239f05195e405f240a",
    "win-x64": "f5cea43414cc33024bbe5867f208d1c9c915d6a38e92abeee07ed9e563662297",
}

def _node(platform):
    """Args for the Node.js release of a platform."""
    release = "node-v{}-{}".format(NODE_VERSION, platform)
    windows = platform.startswith("win-")
    node_type = "zip" if windows else "tar.xz"
    return dict(
        node_member = release + ("/node.exe" if windows else "/bin/node"),
        node_sha256 = NODE_SHA256[platform],
        node_type = node_type,
        node_url = "https://nodejs.org/dist/v{}/{}.{}".format(NODE_VERSION, release, node_type),
    )

def _parse_version(v):
    return [int(u) for u in v.split(".")]

def _empty_repository_impl(ctx):
    ctx.file("MODULE.bazel", """module(name = "{}")""".format(ctx.name))
    ctx.file("BUILD.bazel", "")

_empty_repository = repository_rule(
    implementation = _empty_repository_impl,
)

def emscripten_repo_name(name):
    return "emscripten_bin_{}".format(name)

def _emscripten_deps_impl(ctx):
    version = None

    for mod in ctx.modules:
        for config in mod.tags.config:
            if config.version and version != None:
                fail("More than one emscripten version specified!")
            version = config.version
    if version == None:
        version = "latest"

    if version == "latest":
        version = reversed(sorted(EMSCRIPTEN_TAGS.keys(), key = _parse_version))[0]

    revision = EMSCRIPTEN_TAGS[version]

    emscripten_url = "https://storage.googleapis.com/webassembly/emscripten-releases-builds/{}/{}/wasm-binaries{}.{}"

    remote_emscripten_repository(
        name = emscripten_repo_name("linux"),
        bin_extension = "",
        sha256 = revision.sha_linux,
        strip_prefix = "install",
        type = "tar.xz",
        url = emscripten_url.format("linux", revision.hash, "", "tar.xz"),
        **_node("linux-x64")
    )

    # Not all versions have a linux/arm64 release: https://github.com/emscripten-core/emsdk/issues/547
    if hasattr(revision, "sha_linux_arm64"):
        remote_emscripten_repository(
            name = emscripten_repo_name("linux_arm64"),
            bin_extension = "",
            sha256 = revision.sha_linux_arm64,
            strip_prefix = "install",
            type = "tar.xz",
            url = emscripten_url.format("linux", revision.hash, "-arm64", "tar.xz"),
            **_node("linux-arm64")
        )
    else:
        _empty_repository(
            name = emscripten_repo_name("linux_arm64"),
        )

    remote_emscripten_repository(
        name = emscripten_repo_name("mac"),
        bin_extension = "",
        sha256 = revision.sha_mac,
        strip_prefix = "install",
        type = "tar.xz",
        url = emscripten_url.format("mac", revision.hash, "", "tar.xz"),
        **_node("darwin-x64")
    )

    remote_emscripten_repository(
        name = emscripten_repo_name("mac_arm64"),
        bin_extension = "",
        sha256 = revision.sha_mac_arm64,
        strip_prefix = "install",
        type = "tar.xz",
        url = emscripten_url.format("mac", revision.hash, "-arm64", "tar.xz"),
        **_node("darwin-arm64")
    )

    remote_emscripten_repository(
        name = emscripten_repo_name("win"),
        bin_extension = ".exe",
        sha256 = revision.sha_win,
        strip_prefix = "install",
        type = "zip",
        url = emscripten_url.format("win", revision.hash, "", "zip"),
        **_node("win-x64")
    )

emscripten_deps = module_extension(
    tag_classes = {
        "config": tag_class(
            attrs = {
                "version": attr.string(
                    doc = "Version to use. 'latest' to use latest.",
                    values = ["latest"] + EMSCRIPTEN_TAGS.keys(),
                ),
            },
        ),
    },
    implementation = _emscripten_deps_impl,
)
