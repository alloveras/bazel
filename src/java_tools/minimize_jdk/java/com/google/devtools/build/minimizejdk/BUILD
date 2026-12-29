# Description:
#   Creates the minimized JDK that is embedded in Bazel.

load("@rules_java//java:defs.bzl", "java_binary", "java_library")

package(
    default_visibility = ["//src:__subpackages__"],
)

filegroup(
    name = "srcs",
    srcs = glob(["**"]),
)

java_library(
    name = "minimizejdk",
    srcs = ["MinimizeJdk.java"],
    deps = [
        "//src/java_tools/singlejar/java/com/google/devtools/build/zip",
        "//third_party/java/apache_commons_compress",
    ],
)

# Run as `java -jar minimize_jdk_deploy.jar` by //src:minimize_jdk.bzl, so that
# it doesn't need the java_binary launcher, which is a shell script on Unix.
java_binary(
    name = "minimize_jdk",
    main_class = "com.google.devtools.build.minimizejdk.MinimizeJdk",
    runtime_deps = [":minimizejdk"],
)
