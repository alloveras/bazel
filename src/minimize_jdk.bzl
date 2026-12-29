# Copyright 2026 The Bazel Authors. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Creates the minimized JDK that is embedded in Bazel."""

load("@rules_cc//cc/common:cc_common.bzl", "cc_common")
load("@rules_java//java:defs.bzl", "java_common")

def _minimize_jdk_impl(ctx):
    java_runtime = ctx.attr._java_runtime[java_common.JavaRuntimeInfo]
    cc_toolchain = ctx.attr._cc_toolchain[cc_common.CcToolchainInfo]
    tools = [ctx.file._minimize_jdk, ctx.file.jlink_jdk]
    transitive_tools = [java_runtime.files]

    args = ctx.actions.args()
    args.add("-jar", ctx.file._minimize_jdk)
    if ctx.attr.all_modules:
        args.add("--allmodules")
    if cc_toolchain.objcopy_executable:
        args.add(cc_toolchain.objcopy_executable, format = "--objcopy=%s")
        transitive_tools.append(cc_toolchain.all_files)
    for tool in ctx.files._manifest_tools:
        if tool.extension == "exe":
            args.add(tool, format = "--%s=%%s" % tool.basename.removesuffix(".exe"))
            tools.append(tool)
    args.add(ctx.file.jlink_jdk)
    args.add(ctx.file.jdk)
    args.add(ctx.file.modules)
    args.add(ctx.outputs.out)
    inputs = [ctx.file.jdk, ctx.file.modules]
    if ctx.file.jmods:
        args.add(ctx.file.jmods)
        inputs.append(ctx.file.jmods)

    ctx.actions.run(
        executable = java_runtime.java_executable_exec_path,
        arguments = [args],
        inputs = inputs,
        tools = depset(tools, transitive = transitive_tools),
        outputs = [ctx.outputs.out],
        # Java tools need a UTF-8 locale to operate under paths with Unicode
        # characters.
        env = {"LC_CTYPE": "C.UTF-8"},
        mnemonic = "MinimizeJdk",
        progress_message = "Minimizing JDK into %{output}",
    )
    return DefaultInfo(files = depset([ctx.outputs.out]))

minimize_jdk = rule(
    implementation = _minimize_jdk_impl,
    doc = "Links a JDK with only the given modules into a zip file.",
    attrs = {
        "jdk": attr.label(
            doc = "The JDK archive for the target platform.",
            allow_single_file = True,
            mandatory = True,
        ),
        "jlink_jdk": attr.label(
            doc = "The JDK archive whose jlink and keytool run on the exec " +
                  "platform. Its jlink must have the same build as `jdk`.",
            allow_single_file = True,
            cfg = "exec",
            mandatory = True,
        ),
        "jmods": attr.label(
            doc = "The jmods for `jdk`, if it doesn't ship with them.",
            allow_single_file = True,
        ),
        "modules": attr.label(
            doc = "The modules to keep, one per line.",
            allow_single_file = True,
            mandatory = True,
        ),
        "all_modules": attr.bool(
            doc = "Keep all modules except for incubator modules instead.",
        ),
        "out": attr.output(mandatory = True),
        "_cc_toolchain": attr.label(
            default = "@rules_cc//cc:current_cc_toolchain",
            cfg = "exec",
        ),
        "_java_runtime": attr.label(
            default = "@rules_java//toolchains:current_java_runtime",
            cfg = "exec",
            providers = [java_common.JavaRuntimeInfo],
        ),
        "_manifest_tools": attr.label(
            default = "//src:manifest_tools",
            cfg = "exec",
        ),
        "_minimize_jdk": attr.label(
            default = "//src/java_tools/minimize_jdk/java/com/google/devtools/build/minimizejdk:minimize_jdk_deploy.jar",
            allow_single_file = True,
            cfg = "exec",
        ),
    },
)
