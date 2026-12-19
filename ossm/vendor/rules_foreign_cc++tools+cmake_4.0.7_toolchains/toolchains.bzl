def register_toolchains():
    native.register_toolchain(
    "@cmake-4.0.7-linux-aarch64//:cmake_tool",
    "@cmake-4.0.7-linux-x86_64//:cmake_tool",
    "@cmake-4.0.7-macos-universal//:cmake_tool",
    "@cmake-4.0.7-windows-aarch64//:cmake_tool",
    "@cmake-4.0.7-windows-x86_32//:cmake_tool",
    "@cmake-4.0.7-windows-x86_64//:cmake_tool",
    )
