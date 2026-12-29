load("@rules_java//java:defs.bzl", "java_test")

package(default_visibility = ["//src:__subpackages__"])

filegroup(
    name = "srcs",
    srcs = glob(["**"]),
)

java_test(
    name = "MinimizeJdkTest",
    srcs = ["MinimizeJdkTest.java"],
    deps = [
        "//src/java_tools/minimize_jdk/java/com/google/devtools/build/minimizejdk",
        "//third_party:junit4",
        "//third_party:truth",
        "//third_party/java/apache_commons_compress",
    ],
)
