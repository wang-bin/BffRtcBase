// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "JsppRTCBase",
    platforms: [
        .iOS(.v13),
    ],
    products: [
        .library(
            name: "JsppRTCBase",
            type: .static,
            targets: ["JsppRTCBase"]
        ),
    ],
    dependencies: [
        .package(url: "https://code.jspp.com/laser/quic.git", branch: "1.5.1"),
        .package(url: "https://code.jspp.com/wangbin/webrtc-7871-ios.git", branch: "1.4.16"),
    ],
    targets: [
        .target(
            name: "JsppRTCBase",
            dependencies: [
                .product(name: "JsppRTCQuic", package: "quic"),
                .product(name: "curl", package: "webrtc-7871-ios"),
                .product(name: "openssl", package: "webrtc-7871-ios"),
                .product(name: "ngtcp2", package: "webrtc-7871-ios"),
                .product(name: "nghttp3", package: "webrtc-7871-ios"),
                .product(name: "zstd", package: "webrtc-7871-ios"),
            ],
            path: ".",
            exclude: [
                ".gitmodules",
                "CMakeLists.txt",
                "JMI",
                "TODO.md",
                "quic",
                "run_PbCJson_test.sh",
                "xcfwk.cmake",
            ],
            sources: [
                "Cert.cpp",
                "ClockOffsetStore.cpp",
                "DateTime.cpp",
                "defs.cpp",
                "EventLogger.cpp",
                "PendingRespEvents.cpp",
                "FileLogger.cpp",
                "HttpClient.cpp",
                "Log.cpp",
                "NodeSelector.cpp",
                "PbCJson.cpp",
                "PbCJson_test.cpp",
                "QuicSocket.cpp",
                "Signal.cpp",
                "SignalChannel.cpp",
                "SniUrl.cpp",
                "WebSocket.cpp",
                "ZstdCodec.cpp",
                "laser-ca.der.c",
                "protobuf-c/protobuf-c.c",
                "rtc.pb-c.c",
                "stun_test.cpp",
            ],
            publicHeadersPath: "include",
            // 不要加 -fvisibility=hidden：SwiftPM 静态库经 ld -r 预链接后会把 hidden 符号降级为 local，
            // 导致下游 JsppRTC 链接时报 Undefined symbol。
            cSettings: [
                .define("JSON_NOEXCEPTION"),
                .headerSearchPath("."),
                .headerSearchPath("protobuf-c"),
            ],
            cxxSettings: [
                .define("JSON_NOEXCEPTION"),
                .headerSearchPath("."),
                .headerSearchPath("protobuf-c"),
                .unsafeFlags(["-fno-rtti"]),
            ],
            linkerSettings: [
                .linkedFramework("Network"),
                .linkedFramework("Security"),
                .linkedLibrary("z"),
            ]
        ),
    ],
    cLanguageStandard: .gnu17,
    cxxLanguageStandard: .gnucxx2b
)
