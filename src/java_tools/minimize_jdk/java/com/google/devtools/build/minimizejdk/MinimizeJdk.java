// Copyright 2026 The Bazel Authors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package com.google.devtools.build.minimizejdk;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;
import static java.util.Comparator.comparing;

import com.google.devtools.build.zip.ZipFileEntry;
import com.google.devtools.build.zip.ZipFileEntry.Compression;
import com.google.devtools.build.zip.ZipUtil;
import com.google.devtools.build.zip.ZipWriter;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.CRC32;
import java.util.zip.CheckedInputStream;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.GZIPInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;

/**
 * Creates a minimized JDK from a full one, with only the given modules. It runs on any host and can
 * produce a minimized JDK for any target platform, including Windows, without any tools from the
 * host.
 *
 * <p>Usage: {@code MinimizeJdk [<options>] <tool_jdk> <full_jdk> <modules_file> <output_zip>
 * [<jmods_archive>]}
 *
 * <p>Options:
 *
 * <ul>
 *   <li>{@code --allmodules}: keep all modules except for incubator modules, rather than those in
 *       {@code modules_file}.
 *   <li>{@code --objcopy=<path>}: the objcopy that jlink uses to strip debug symbols from native
 *       libraries on Linux hosts, rather than the one on the PATH.
 *   <li>{@code --read_manifest=<path>} and {@code --write_manifest=<path>}: the tools that patch
 *       the app manifest of java.exe for Windows targets, which only run on Windows hosts.
 * </ul>
 *
 * <p>Arguments:
 *
 * <ul>
 *   <li>{@code tool_jdk}: a JDK for the host, whose jlink and keytool are used. Its jlink must have
 *       the same build as the full JDK.
 *   <li>{@code full_jdk}: the JDK for the target platform to minimize.
 *   <li>{@code modules_file}: the modules to keep, one per line.
 *   <li>{@code output_zip}: the minimized JDK, as a zip file with a single top-level directory.
 *   <li>{@code jmods_archive}: optional jmods for full JDKs that don't ship with them (e.g.
 *       Adoptium Temurin with JEP 493 enabled).
 * </ul>
 *
 * <p>The JDKs and jmods can be zip files or tarballs, optionally gzipped, and are told apart by
 * their content, since they aren't necessarily named after their format.
 */
public final class MinimizeJdk {
  private MinimizeJdk() {}

  /**
   * Options for the JVM that runs the Bazel server, which are either required or recommended when
   * using the embedded JDK on platforms that use a minified JDK. Setting these options here rather
   * than in blaze.cc avoids the need to detect compatible JDKs.
   *
   * <ul>
   *   <li>Native access is required for the JNI library.
   *   <li>Compact object headers reduce retained and peak memory usage.
   *   <li>The heap free ratios preserve heap shrinking after System.gc(), which Bazel uses to
   *       release memory when idle and after clean. JDK 27 changed G1's defaults to 0 and 100,
   *       disabling resizing after a full GC (JDK-8238686). Explicit --host_jvm_args override these
   *       defaults embedded by jlink.
   * </ul>
   */
  private static final String JVM_OPTIONS =
      "--enable-native-access=ALL-UNNAMED -XX:+UseCompactObjectHeaders"
          + " -XX:MinHeapFreeRatio=40 -XX:MaxHeapFreeRatio=70";

  /**
   * SHA-256 fingerprints (as printed by {@code keytool -list -v}, without colons) of root CA
   * certificates to remove from the embedded JDK's truststore (Sectigo AAA Certificate Services
   * cross-sign root & eMudhra roots), to address the eMudhra intermediate CA private key compromise
   * (see https://emudhra.we-have-a-problem.com/).
   */
  private static final List<String> DISTRUSTED_SHA256 =
      List.of(
          // CN=AAA Certificate Services
          "D7A7A0FB5D7E2731D771E9484EBCDEF71D5F0C3E0A2948782BC83EE0EA699EF4",
          // CN=emSign ECC Root CA - G3
          "86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B",
          // CN=emSign Root CA - G1
          "40F6AF0346A99AA1CD1D555A4E9CCE62C7F9634603EE406615833DC8C8D00367",
          // CN=emSign Root CA - G2
          "1AA0C2709E831BD6E3B5129A00BA41F7EEEF020872F1E6504BF0F6C3F24F3AF3",
          // CN=emSign Root CA - C1
          "125609AA301DA0A249B97A8239CB6A34216F44DCAC9F3954B14292F2E8C8608F",
          // CN=emSign ECC Root CA - C3
          "BC4D809B15189D78DB3E1D8CF4F9726A795DA1643CA5F1358E1DDB0EDC0D7EB3");

  private static final String CACERTS_PASSWORD = "changeit";

  /** The single top-level directory of the output zip. */
  private static final String OUTPUT_ROOT = "reduced";

  private static final String HOST_OS = System.getProperty("os.name").toLowerCase();

  /** An error that is reported without a stack trace. */
  static final class MinimizeJdkException extends Exception {
    MinimizeJdkException(String message) {
      super(message);
    }
  }

  public static void main(String[] args) throws IOException, InterruptedException {
    try {
      run(args);
    } catch (MinimizeJdkException e) {
      System.err.println("ERROR: " + e.getMessage());
      System.exit(1);
    }
  }

  private static void run(String[] args)
      throws IOException, InterruptedException, MinimizeJdkException {
    boolean allModules = false;
    Path objcopy = null;
    Path readManifest = null;
    Path writeManifest = null;
    List<String> argList = new ArrayList<>();
    for (String arg : args) {
      if (arg.equals("--allmodules")) {
        allModules = true;
      } else if (arg.startsWith("--objcopy=")) {
        objcopy = optionPath(arg);
      } else if (arg.startsWith("--read_manifest=")) {
        readManifest = optionPath(arg);
      } else if (arg.startsWith("--write_manifest=")) {
        writeManifest = optionPath(arg);
      } else if (arg.startsWith("--")) {
        throw new MinimizeJdkException("unknown option: " + arg);
      } else {
        argList.add(arg);
      }
    }
    if (argList.size() != 4 && argList.size() != 5) {
      throw new MinimizeJdkException(
          "Usage: MinimizeJdk [--allmodules] [--objcopy=<path>] [--read_manifest=<path>"
              + " --write_manifest=<path>] <tool_jdk> <full_jdk> <modules_file> <output_zip>"
              + " [<jmods_archive>]");
    }
    Path toolJdk = Path.of(argList.get(0)).toAbsolutePath();
    Path fullJdk = Path.of(argList.get(1)).toAbsolutePath();
    Path modulesFile = Path.of(argList.get(2)).toAbsolutePath();
    Path output = Path.of(argList.get(3)).toAbsolutePath();
    Path jmodsArchive = argList.size() == 5 ? Path.of(argList.get(4)).toAbsolutePath() : null;

    // Work next to the output rather than in the system temporary directory, which may be on
    // another file system or shared between actions.
    Path workDir = Files.createTempDirectory(output.getParent(), "minimize_jdk");
    try {
      // The tool JDK runs on the host, the target JDK may be for another platform.
      Path toolJdkHome = findJdkHome(extract(toolJdk, workDir.resolve("tool_jdk")));
      Path targetJdkHome = findJdkHome(extract(fullJdk, workDir.resolve("target_jdk")));
      boolean targetWindows = Files.isRegularFile(targetJdkHome.resolve("bin/java.exe"));

      Path jmods = targetJdkHome.resolve("jmods");
      if (!Files.isRegularFile(jmods.resolve("java.base.jmod"))) {
        if (jmodsArchive == null) {
          throw new MinimizeJdkException(
              "Full JDK does not contain jmods/java.base.jmod and no separate jmods archive was"
                  + " provided. Cross-jlinking requires jmods. JDKs with JEP 493 enabled (e.g."
                  + " Adoptium Temurin 24+) need a separate jmods download.");
        }
        addJmods(jmodsArchive, jmods, workDir.resolve("jmods"));
      }

      List<String> modules = allModules ? allModules(jmods) : modulesFromFile(modulesFile);
      if (targetWindows) {
        // This module is Windows-specific: it allows the usage of the Windows truststore, e.g.
        // -Djavax.net.ssl.trustStoreType=WINDOWS-ROOT.
        modules.add("jdk.crypto.mscapi");
      }

      Path reduced = targetJdkHome.resolve(OUTPUT_ROOT);
      List<String> jlink = new ArrayList<>();
      jlink.add(tool(toolJdkHome, "jlink").toString());
      jlink.addAll(
          List.of("--module-path", "./jmods/", "--add-modules", String.join(",", modules)));
      jlink.add("--vm=server");
      // This is what --strip-debug does, except that it always runs the objcopy on the PATH.
      jlink.add("--strip-java-debug-attributes");
      // Only jlink on Linux has the plugin that strips native debug symbols, and only Linux JDKs
      // have them inline. macOS and Windows JDKs ship them separately, and rewriting their
      // binaries would invalidate their code signatures.
      if (HOST_OS.startsWith("linux") && targetOs(targetJdkHome).equals("Linux")) {
        jlink.add(
            objcopy != null
                ? "--strip-native-debug-symbols=objcopy=" + objcopy
                : "--strip-native-debug-symbols=exclude-debuginfo-files");
      }
      jlink.addAll(
          List.of(
              "--no-man-pages",
              "--no-header-files",
              "--add-options= " + JVM_OPTIONS,
              "--output",
              OUTPUT_ROOT));
      run(targetJdkHome, jlink.toArray(String[]::new));

      // This must run after jlink, which populates the truststore from jmods/java.base.jmod.
      removeDistrustedCerts(tool(toolJdkHome, "keytool"), reduced.resolve("lib/security/cacerts"));
      if (targetWindows) {
        patchJavaExeManifest(reduced.resolve("bin/java.exe"), readManifest, writeManifest);
      }
      for (String file :
          List.of("DISCLAIMER", "readme.txt", "legal/java.base/ASSEMBLY_EXCEPTION")) {
        Path source = targetJdkHome.resolve(file);
        if (Files.isRegularFile(source)) {
          Files.copy(source, reduced.resolve(source.getFileName().toString()), REPLACE_EXISTING);
        }
      }
      // These are necessary for --host_jvm_debug to work.
      if (targetWindows) {
        for (String library : List.of("dt_socket.dll", "jdwp.dll")) {
          Files.copy(
              targetJdkHome.resolve("bin/" + library),
              reduced.resolve("bin/" + library),
              REPLACE_EXISTING);
        }
      } else {
        for (String library : List.of("libdt_socket", "libjdwp")) {
          copyMatching(targetJdkHome.resolve("lib"), library + ".*", reduced.resolve("lib"));
        }
      }

      writeZip(reduced, OUTPUT_ROOT, output);
    } finally {
      deleteRecursively(workDir);
    }
  }

  /** Returns the absolute path in the value of a {@code --name=path} option. */
  private static Path optionPath(String option) {
    return Path.of(option.substring(option.indexOf('=') + 1)).toAbsolutePath();
  }

  private static List<String> modulesFromFile(Path modulesFile) throws IOException {
    List<String> modules = new ArrayList<>();
    for (String line : Files.readAllLines(modulesFile, UTF_8)) {
      String module = line.strip();
      if (!module.isEmpty()) {
        modules.add(module);
      }
    }
    // jdeps doesn't find the dependency on this module, but it is still necessary for TLSv1.3.
    modules.add("jdk.crypto.ec");
    return modules;
  }

  /**
   * Returns all modules in the given jmods directory except for incubator modules, which Bazel
   * doesn't use and which cause jlink to emit a warning.
   */
  private static List<String> allModules(Path jmods) throws IOException {
    List<String> modules = new ArrayList<>();
    try (DirectoryStream<Path> files = Files.newDirectoryStream(jmods, "*.jmod")) {
      for (Path file : files) {
        String module = file.getFileName().toString().replaceFirst("\\.jmod$", "");
        if (!module.startsWith("jdk.incubator.")) {
          modules.add(module);
        }
      }
    }
    Collections.sort(modules);
    return modules;
  }

  /** Returns the {@code OS_NAME} of a JDK from its {@code release} file, e.g. "Linux". */
  static String targetOs(Path jdkHome) throws IOException, MinimizeJdkException {
    for (String line : Files.readAllLines(jdkHome.resolve("release"), UTF_8)) {
      if (line.startsWith("OS_NAME=")) {
        return line.substring("OS_NAME=".length()).strip().replace("\"", "");
      }
    }
    throw new MinimizeJdkException("no OS_NAME in " + jdkHome.resolve("release"));
  }

  /** Returns the path of a JDK tool, which has an .exe extension on Windows. */
  private static Path tool(Path jdkHome, String name) {
    Path exe = jdkHome.resolve("bin/" + name + ".exe");
    return Files.isRegularFile(exe) ? exe : jdkHome.resolve("bin/" + name);
  }

  /**
   * Returns the home directory of an extracted JDK, the directory with its {@code release} file.
   * Some JDK archives (e.g. macOS .jdk bundles) nest it in additional directories like {@code
   * Contents/Home}.
   */
  static Path findJdkHome(Path dir) throws IOException, MinimizeJdkException {
    try (Stream<Path> files = Files.walk(dir, 4)) {
      return files
          .filter(p -> p.getFileName().toString().equals("release") && Files.isRegularFile(p))
          .min(comparing(Path::getNameCount).thenComparing(Path::toString))
          .orElseThrow(() -> new MinimizeJdkException("could not find 'release' file in " + dir))
          .getParent();
    }
  }

  /** Adds the jmod files from the given archive to the jmods directory of a JDK. */
  private static void addJmods(Path archive, Path jmods, Path tmpDir)
      throws IOException, MinimizeJdkException {
    extract(archive, tmpDir);
    Files.createDirectories(jmods);
    List<Path> jmodFiles;
    try (Stream<Path> files = Files.walk(tmpDir)) {
      jmodFiles =
          files
              .filter(p -> p.getFileName().toString().endsWith(".jmod") && Files.isRegularFile(p))
              .toList();
    }
    if (jmodFiles.isEmpty()) {
      throw new MinimizeJdkException("no jmod files found in " + archive);
    }
    for (Path jmod : jmodFiles) {
      Files.move(jmod, jmods.resolve(jmod.getFileName()));
    }
  }

  /** The archive formats that JDKs and jmods come in. */
  enum Format {
    ZIP,
    GZIPPED_TAR,
    TAR,
  }

  /** Tells archive formats apart by their content, as archives aren't always named after them. */
  static Format detectFormat(Path archive) throws IOException {
    byte[] magic = new byte[4];
    int n;
    try (InputStream in = Files.newInputStream(archive)) {
      n = in.readNBytes(magic, 0, magic.length);
    }
    if (n >= 2 && magic[0] == 'P' && magic[1] == 'K') {
      return Format.ZIP;
    }
    if (n >= 2 && (magic[0] & 0xff) == 0x1f && (magic[1] & 0xff) == 0x8b) {
      return Format.GZIPPED_TAR;
    }
    return Format.TAR;
  }

  /**
   * Extracts an archive into a new directory, preserving the permissions and symbolic links that it
   * records. Returns the directory.
   */
  static Path extract(Path archive, Path dir) throws IOException, MinimizeJdkException {
    Files.createDirectories(dir);
    Extractor extractor = new Extractor(dir);
    Format format = detectFormat(archive);
    switch (format) {
      case ZIP -> {
        try (ZipFile zip = ZipFile.builder().setPath(archive).get()) {
          for (ZipArchiveEntry entry : Collections.list(zip.getEntriesInPhysicalOrder())) {
            if (entry.isDirectory()) {
              extractor.directory(entry.getName());
            } else if (entry.isUnixSymlink()) {
              extractor.symlink(entry.getName(), zip.getUnixSymlink(entry));
            } else {
              try (InputStream in = zip.getInputStream(entry)) {
                extractor.file(entry.getName(), in, entry.getUnixMode());
              }
            }
          }
        }
      }
      case GZIPPED_TAR, TAR -> {
        try (InputStream file = new BufferedInputStream(Files.newInputStream(archive));
            InputStream in = format == Format.GZIPPED_TAR ? new GZIPInputStream(file) : file;
            TarArchiveInputStream tar = new TarArchiveInputStream(in)) {
          TarArchiveEntry entry;
          while ((entry = tar.getNextEntry()) != null) {
            if (entry.isDirectory()) {
              extractor.directory(entry.getName());
            } else if (entry.isSymbolicLink()) {
              extractor.symlink(entry.getName(), entry.getLinkName());
            } else if (entry.isLink()) {
              extractor.hardLink(entry.getName(), entry.getLinkName());
            } else if (entry.isFile()) {
              extractor.file(entry.getName(), tar, entry.getMode());
            }
            // Ignore special files, which JDKs don't contain.
          }
        }
      }
    }
    extractor.finish();
    return dir;
  }

  /** Writes the entries of an archive to a directory. */
  private static final class Extractor {
    private final Path dir;

    /** Symbolic links that couldn't be created, to replace with copies of their targets. */
    private final Map<Path, Path> copiedSymlinks = new LinkedHashMap<>();

    Extractor(Path dir) {
      this.dir = dir;
    }

    /** Returns the path of an entry, which must not escape the directory. */
    private Path resolve(String name) throws MinimizeJdkException {
      Path path = dir.resolve(name).normalize();
      if (!path.startsWith(dir)) {
        throw new MinimizeJdkException("archive entry escapes the extraction directory: " + name);
      }
      return path;
    }

    void directory(String name) throws IOException, MinimizeJdkException {
      Files.createDirectories(resolve(name));
    }

    void file(String name, InputStream in, int mode) throws IOException, MinimizeJdkException {
      Path path = resolve(name);
      Files.createDirectories(path.getParent());
      Files.copy(in, path, REPLACE_EXISTING);
      setMode(path, mode);
    }

    // Links are created in archive order, like tar does, replacing earlier entries at the same
    // path.

    void symlink(String name, String target) throws IOException, MinimizeJdkException {
      Path path = resolve(name);
      Path targetPath = path.getFileSystem().getPath(target);
      Path resolved = path.getParent().resolve(targetPath).normalize();
      if (targetPath.isAbsolute() || !resolved.startsWith(dir)) {
        throw new MinimizeJdkException(
            "symbolic link escapes the extraction directory: " + name + " -> " + target);
      }
      Files.createDirectories(path.getParent());
      Files.deleteIfExists(path);
      try {
        Files.createSymbolicLink(path, targetPath);
      } catch (IOException | UnsupportedOperationException e) {
        // Creating symbolic links can require privileges on Windows, so copy the target instead,
        // once it's extracted.
        copiedSymlinks.put(path, resolved);
      }
    }

    void hardLink(String name, String target) throws IOException, MinimizeJdkException {
      Path path = resolve(name);
      Files.createDirectories(path.getParent());
      // The target always comes earlier in the archive. Copying it rather than linking to it also
      // works for targets that are symbolic links, and on file systems without hard links.
      Files.copy(resolve(target), path, REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);
    }

    void finish() throws IOException {
      for (Map.Entry<Path, Path> link : copiedSymlinks.entrySet()) {
        if (!Files.isRegularFile(link.getValue())) {
          throw new IOException(
              "could not create symbolic link " + link.getKey() + " to " + link.getValue());
        }
        Files.copy(
            link.getValue(), link.getKey(), REPLACE_EXISTING, StandardCopyOption.COPY_ATTRIBUTES);
      }
    }

    /** Applies the permission bits of a Unix file mode, if the archive records one. */
    private static void setMode(Path path, int mode) throws IOException {
      PosixFileAttributeView view =
          Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
      if (view == null || (mode & 0777) == 0) {
        return;
      }
      Set<PosixFilePermission> permissions = EnumSet.noneOf(PosixFilePermission.class);
      PosixFilePermission[] values = PosixFilePermission.values();
      for (int i = 0; i < values.length; i++) {
        // PosixFilePermission lists the permissions from OWNER_READ (0400) to OTHERS_EXECUTE (01).
        if ((mode & (0400 >> i)) != 0) {
          permissions.add(values[i]);
        }
      }
      view.setPermissions(permissions);
    }
  }

  /**
   * Removes the distrusted certificates from a truststore with keytool, the JDK's own tool for
   * editing it, so that the truststore stays in the format that the JDK expects.
   */
  private static void removeDistrustedCerts(Path keytool, Path cacerts)
      throws IOException, InterruptedException, MinimizeJdkException {
    for (String alias : findAliases(cacerts, DISTRUSTED_SHA256)) {
      run(
          null,
          keytool.toString(),
          "-delete",
          "-alias",
          alias,
          "-keystore",
          cacerts.toString(),
          "-storepass",
          CACERTS_PASSWORD);
    }
  }

  /**
   * Returns the aliases of the certificates in a truststore with the given SHA-256 fingerprints, in
   * the order of the fingerprints.
   */
  static List<String> findAliases(Path cacerts, List<String> fingerprints)
      throws IOException, MinimizeJdkException {
    KeyStore keyStore;
    // A certificate can be in a truststore under more than one alias.
    Map<String, List<String>> aliasesByFingerprint = new LinkedHashMap<>();
    try {
      keyStore = KeyStore.getInstance(cacerts.toFile(), CACERTS_PASSWORD.toCharArray());
      MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
      for (String alias : Collections.list(keyStore.aliases())) {
        Certificate cert = keyStore.getCertificate(alias);
        if (cert != null) {
          String fingerprint =
              HexFormat.of().withUpperCase().formatHex(sha256.digest(cert.getEncoded()));
          aliasesByFingerprint.computeIfAbsent(fingerprint, k -> new ArrayList<>()).add(alias);
        }
      }
    } catch (GeneralSecurityException e) {
      throw new MinimizeJdkException("could not read " + cacerts + ": " + e);
    }
    List<String> aliases = new ArrayList<>();
    for (String fingerprint : fingerprints) {
      aliases.addAll(aliasesByFingerprint.getOrDefault(fingerprint, List.of()));
    }
    return aliases;
  }

  /**
   * Patches the app manifest of the java.exe launcher to force its active code page to UTF-8 on
   * Windows 1903 and later, which is required for proper support of Unicode characters outside the
   * system code page. The JDK currently (as of JDK 23) doesn't support this natively:
   * https://mail.openjdk.org/pipermail/core-libs-dev/2024-November/133773.html
   */
  private static void patchJavaExeManifest(Path javaExe, Path readManifest, Path writeManifest)
      throws IOException, InterruptedException, MinimizeJdkException {
    if (!HOST_OS.startsWith("windows") || readManifest == null || writeManifest == null) {
      System.err.println(
          "WARNING: not patching the app manifest of java.exe: only supported when building on"
              + " Windows");
      return;
    }
    String manifest = new String(capture(null, readManifest.toString(), javaExe.toString()), UTF_8);
    String patched =
        manifest.replace(
            "</asmv3:windowsSettings>",
            "<activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\">"
                + "UTF-8</activeCodePage></asmv3:windowsSettings>");
    capture(patched.getBytes(UTF_8), writeManifest.toString(), javaExe.toString());
  }

  /**
   * Copies the files in a directory whose names match a glob to another directory, replacing any
   * that jlink already put there.
   */
  private static void copyMatching(Path dir, String glob, Path destination)
      throws IOException, MinimizeJdkException {
    boolean copied = false;
    try (DirectoryStream<Path> files = Files.newDirectoryStream(dir, glob)) {
      for (Path file : files) {
        Files.copy(file, destination.resolve(file.getFileName().toString()), REPLACE_EXISTING);
        copied = true;
      }
    }
    if (!copied) {
      throw new MinimizeJdkException("no files matching " + glob + " in " + dir);
    }
  }

  /** Runs a command in the given working directory, or the current one if null. */
  private static void run(Path workingDir, String... command)
      throws IOException, InterruptedException, MinimizeJdkException {
    ProcessBuilder builder = new ProcessBuilder(command).inheritIO();
    if (workingDir != null) {
      builder.directory(workingDir.toFile());
    }
    waitFor(builder.start(), command);
  }

  /** Runs a command with the given input, or none if null, and returns what it prints to stdout. */
  private static byte[] capture(byte[] input, String... command)
      throws IOException, InterruptedException, MinimizeJdkException {
    Process process =
        new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start();
    try (OutputStream stdin = process.getOutputStream()) {
      if (input != null) {
        stdin.write(input);
      }
    }
    byte[] output = process.getInputStream().readAllBytes();
    waitFor(process, command);
    return output;
  }

  private static void waitFor(Process process, String... command)
      throws InterruptedException, MinimizeJdkException {
    int exitCode = process.waitFor();
    if (exitCode != 0) {
      throw new MinimizeJdkException(
          String.join(" ", command) + " failed with exit code " + exitCode);
    }
  }

  /**
   * Writes a directory to a zip file, under the given top-level directory. Entries are sorted, have
   * a fixed timestamp and record their Unix permissions.
   */
  static void writeZip(Path dir, String root, Path output) throws IOException {
    List<Path> paths;
    try (Stream<Path> files = Files.walk(dir, FileVisitOption.FOLLOW_LINKS)) {
      paths = files.sorted(comparing(p -> relativeName(dir, p))).toList();
    }
    // Files are deflated to this file first, since the sizes have to be known before the data is
    // written. This keeps memory use low even for lib/modules, which can be over 100 MB.
    Path deflated = output.resolveSibling(output.getFileName() + ".deflated");
    try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(output));
        ZipWriter zip = new ZipWriter(out, UTF_8, /* allowZip64= */ true)) {
      for (Path path : paths) {
        String relative = relativeName(dir, path);
        String name = relative.isEmpty() ? root : root + "/" + relative;
        if (Files.isDirectory(path)) {
          writeDirectoryEntry(zip, name + "/", unixMode(path, true));
        } else {
          writeFileEntry(zip, name, path, unixMode(path, false), deflated);
        }
      }
      zip.finish();
    } finally {
      Files.deleteIfExists(deflated);
    }
  }

  /** Returns the path of a file relative to a directory, with forward slashes. */
  private static String relativeName(Path dir, Path path) {
    return dir.relativize(path).toString().replace('\\', '/');
  }

  private static final int S_IFDIR = 0040000;
  private static final int S_IFREG = 0100000;

  /** MS-DOS directory attribute, which zip tools set alongside the Unix mode of directories. */
  private static final int MSDOS_DIRECTORY = 0x10;

  /** "Version made by" for Unix (3, in the upper byte) and zip format 2.0. */
  private static final short VERSION_MADE_BY_UNIX = (3 << 8) | 20;

  private static int unixMode(Path path, boolean directory) throws IOException {
    int permissions;
    PosixFileAttributeView view = Files.getFileAttributeView(path, PosixFileAttributeView.class);
    if (view != null) {
      permissions = 0;
      PosixFilePermission[] values = PosixFilePermission.values();
      Set<PosixFilePermission> set = view.readAttributes().permissions();
      for (int i = 0; i < values.length; i++) {
        if (set.contains(values[i])) {
          permissions |= 0400 >> i;
        }
      }
    } else {
      // Without POSIX permissions (on Windows), only the executable bit can be approximated.
      permissions = directory || Files.isExecutable(path) ? 0755 : 0644;
    }
    return (directory ? S_IFDIR : S_IFREG) | permissions;
  }

  private static void writeDirectoryEntry(ZipWriter zip, String name, int unixMode)
      throws IOException {
    ZipFileEntry entry = newEntry(name, unixMode, Compression.STORED);
    entry.setSize(0);
    entry.setCompressedSize(0);
    entry.setCrc(0);
    zip.putNextEntry(entry);
    zip.closeEntry();
  }

  /** Writes a file, deflated unless that doesn't make it smaller, using a temporary file. */
  private static void writeFileEntry(
      ZipWriter zip, String name, Path file, int unixMode, Path deflated) throws IOException {
    CRC32 crc = new CRC32();
    long size;
    Deflater deflater = new Deflater(Deflater.DEFAULT_COMPRESSION, /* nowrap= */ true);
    try (InputStream in = new CheckedInputStream(Files.newInputStream(file), crc);
        OutputStream out =
            new DeflaterOutputStream(Files.newOutputStream(deflated), deflater, BUFFER_SIZE)) {
      size = in.transferTo(out);
    } finally {
      deflater.end();
    }
    long compressedSize = Files.size(deflated);
    boolean stored = compressedSize >= size;

    ZipFileEntry entry =
        newEntry(name, unixMode, stored ? Compression.STORED : Compression.DEFLATED);
    entry.setSize(size);
    entry.setCompressedSize(stored ? size : compressedSize);
    entry.setCrc(crc.getValue());
    zip.putNextEntry(entry);
    Files.copy(stored ? file : deflated, zip);
    zip.closeEntry();
  }

  private static ZipFileEntry newEntry(String name, int unixMode, Compression method) {
    ZipFileEntry entry = new ZipFileEntry(name);
    entry.setTime(ZipUtil.DOS_EPOCH);
    entry.setVersion(VERSION_MADE_BY_UNIX);
    entry.setExternalAttributes(
        (unixMode << 16) | ((unixMode & S_IFDIR) != 0 ? MSDOS_DIRECTORY : 0));
    entry.setMethod(method);
    return entry;
  }

  private static final int BUFFER_SIZE = 64 * 1024;

  private static void deleteRecursively(Path dir) throws IOException {
    if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    try (Stream<Path> paths = Files.walk(dir)) {
      for (Path path : paths.sorted(Collections.reverseOrder()).toList()) {
        // Make extracted read-only files deletable on Windows.
        path.toFile().setWritable(true);
        Files.delete(path);
      }
    }
  }
}
