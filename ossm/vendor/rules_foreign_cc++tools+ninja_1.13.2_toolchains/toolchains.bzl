def register_toolchains():
    native.register_toolchain(
    "@ninja-1.13.2-linux-aarch64//:ninja_tool",
    "@ninja-1.13.2-linux-x86_64//:ninja_tool",
    "@ninja-1.13.2-macos-aarch64//:ninja_tool",
    "@ninja-1.13.2-macos-x86_64//:ninja_tool",
    "@ninja-1.13.2-windows-aarch64//:ninja_tool",
    "@ninja-1.13.2-windows-x86_64//:ninja_tool",
    )
