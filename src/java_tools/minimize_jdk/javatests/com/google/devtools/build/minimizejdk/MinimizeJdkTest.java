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

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertThrows;

import com.google.devtools.build.minimizejdk.MinimizeJdk.Format;
import com.google.devtools.build.minimizejdk.MinimizeJdk.MinimizeJdkException;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPOutputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class MinimizeJdkTest {
  private static final boolean POSIX =
      !System.getProperty("os.name").toLowerCase().startsWith("windows");

  private Path tmp;

  @Before
  public void setUp() throws IOException {
    tmp = Files.createTempDirectory(Path.of(System.getenv("TEST_TMPDIR")), "minimize_jdk_test");
  }

  @Test
  public void detectFormat_usesContentNotName() throws IOException {
    Path zip = tmp.resolve("jdk.tar.gz");
    writeZip(zip, List.of(file("a", "a", 0644)));
    Path gzippedTar = tmp.resolve("jdk.zip");
    writeTar(gzippedTar, true, List.of(file("a", "a", 0644)));
    Path tar = tmp.resolve("jdk");
    writeTar(tar, false, List.of(file("a", "a", 0644)));

    assertThat(MinimizeJdk.detectFormat(zip)).isEqualTo(Format.ZIP);
    assertThat(MinimizeJdk.detectFormat(gzippedTar)).isEqualTo(Format.GZIPPED_TAR);
    assertThat(MinimizeJdk.detectFormat(tar)).isEqualTo(Format.TAR);
  }

  @Test
  public void extract_tar_preservesModesAndLinks() throws Exception {
    Path archive = tmp.resolve("jdk.tar.gz");
    writeTar(
        archive,
        true,
        List.of(
            // Symbolic links may precede their targets, hard links follow them.
            symlink("jdk/lib/libjli.so", "../bin/libjli.so"),
            dir("jdk/bin/"),
            file("jdk/bin/java", "java", 0755),
            hardLink("jdk/bin/java2", "jdk/bin/java"),
            file("jdk/bin/libjli.so", "jli", 0644),
            file("jdk/release", "JAVA_VERSION=\"27\"", 0444)));

    Path dir = MinimizeJdk.extract(archive, tmp.resolve("out"));

    assertThat(Files.readString(dir.resolve("jdk/bin/java"))).isEqualTo("java");
    assertThat(Files.readString(dir.resolve("jdk/bin/java2"))).isEqualTo("java");
    assertThat(Files.readString(dir.resolve("jdk/lib/libjli.so"))).isEqualTo("jli");
    if (POSIX) {
      assertThat(Files.readSymbolicLink(dir.resolve("jdk/lib/libjli.so")).toString())
          .isEqualTo("../bin/libjli.so");
      assertThat(mode(dir.resolve("jdk/bin/java"))).isEqualTo("rwxr-xr-x");
      assertThat(mode(dir.resolve("jdk/bin/java2"))).isEqualTo("rwxr-xr-x");
      assertThat(mode(dir.resolve("jdk/bin/libjli.so"))).isEqualTo("rw-r--r--");
      assertThat(mode(dir.resolve("jdk/release"))).isEqualTo("r--r--r--");
    }
  }

  @Test
  public void extract_zip_preservesModesAndLinks() throws Exception {
    Path archive = tmp.resolve("jdk");
    writeZip(
        archive,
        List.of(
            dir("jdk/bin/"),
            file("jdk/bin/java", "java", 0755),
            file("jdk/release", "JAVA_VERSION=\"27\"", 0644),
            symlink("jdk/bin/javaw", "java")));

    Path dir = MinimizeJdk.extract(archive, tmp.resolve("out"));

    assertThat(Files.readString(dir.resolve("jdk/bin/java"))).isEqualTo("java");
    assertThat(Files.readString(dir.resolve("jdk/bin/javaw"))).isEqualTo("java");
    if (POSIX) {
      assertThat(Files.isSymbolicLink(dir.resolve("jdk/bin/javaw"))).isTrue();
      assertThat(mode(dir.resolve("jdk/bin/java"))).isEqualTo("rwxr-xr-x");
      assertThat(mode(dir.resolve("jdk/release"))).isEqualTo("rw-r--r--");
    }
  }

  @Test
  public void extract_rejectsEntriesOutsideOfDirectory() throws IOException {
    Path archive = tmp.resolve("evil.tar");
    writeTar(archive, false, List.of(file("jdk/../../evil", "evil", 0644)));

    MinimizeJdkException e =
        assertThrows(
            MinimizeJdkException.class, () -> MinimizeJdk.extract(archive, tmp.resolve("out")));
    assertThat(e).hasMessageThat().contains("jdk/../../evil");
    assertThat(Files.exists(tmp.resolve("evil"))).isFalse();
  }

  @Test
  public void extract_rejectsHardLinksOutsideOfDirectory() throws IOException {
    Path archive = tmp.resolve("evil.tar");
    writeTar(archive, false, List.of(hardLink("jdk/passwd", "../../etc/passwd")));

    assertThrows(
        MinimizeJdkException.class, () -> MinimizeJdk.extract(archive, tmp.resolve("out")));
  }

  @Test
  public void extract_rejectsSymlinksOutsideOfDirectory() throws IOException {
    for (String target : List.of("../../etc/passwd", "/etc/passwd")) {
      Path archive = tmp.resolve("evil.tar");
      writeTar(archive, false, List.of(symlink("jdk/DISCLAIMER", target)));

      MinimizeJdkException e =
          assertThrows(
              MinimizeJdkException.class, () -> MinimizeJdk.extract(archive, tmp.resolve("out")));
      assertThat(e).hasMessageThat().contains(target);
    }
  }

  @Test
  public void extract_appliesEntriesInOrder() throws Exception {
    Path archive = tmp.resolve("jdk.tar");
    writeTar(
        archive,
        false,
        List.of(
            file("jdk/lib/libjvm.so", "jvm", 0755),
            symlink("jdk/lib/libjsig.so", "libjvm.so"),
            // A hard link to a symbolic link gets the content of its target.
            hardLink("jdk/lib/libjsig2.so", "jdk/lib/libjsig.so"),
            // Later entries replace earlier ones at the same path.
            file("jdk/lib/libold.so", "old", 0644),
            symlink("jdk/lib/libold.so", "libjvm.so"),
            symlink("jdk/lib/libnew.so", "libold.so"),
            file("jdk/lib/libnew.so", "new", 0644)));

    Path dir = MinimizeJdk.extract(archive, tmp.resolve("out"));

    assertThat(Files.readString(dir.resolve("jdk/lib/libjsig.so"))).isEqualTo("jvm");
    assertThat(Files.readString(dir.resolve("jdk/lib/libjsig2.so"))).isEqualTo("jvm");
    assertThat(Files.readString(dir.resolve("jdk/lib/libold.so"))).isEqualTo("jvm");
    assertThat(Files.readString(dir.resolve("jdk/lib/libnew.so"))).isEqualTo("new");
    assertThat(Files.isSymbolicLink(dir.resolve("jdk/lib/libnew.so"))).isFalse();
    if (POSIX) {
      assertThat(Files.isSymbolicLink(dir.resolve("jdk/lib/libold.so"))).isTrue();
    }
  }

  @Test
  public void findJdkHome_findsNestedHome() throws Exception {
    Path dir = tmp.resolve("jdk");
    Files.createDirectories(dir.resolve("zulu.jdk/Contents/Home/lib/foo"));
    Files.writeString(dir.resolve("zulu.jdk/Contents/Home/release"), "");
    // A deeper file with the same name doesn't count.
    Files.writeString(dir.resolve("zulu.jdk/Contents/Home/lib/foo/release"), "");

    assertThat(MinimizeJdk.findJdkHome(dir)).isEqualTo(dir.resolve("zulu.jdk/Contents/Home"));
  }

  @Test
  public void findJdkHome_failsWithoutReleaseFile() throws IOException {
    Path dir = Files.createDirectories(tmp.resolve("jdk/bin"));

    MinimizeJdkException e =
        assertThrows(MinimizeJdkException.class, () -> MinimizeJdk.findJdkHome(dir));
    assertThat(e).hasMessageThat().contains("could not find 'release' file");
  }

  @Test
  public void targetOs_readsReleaseFile() throws Exception {
    Path linux = Files.createDirectories(tmp.resolve("linux"));
    Files.writeString(linux.resolve("release"), "IMPLEMENTOR=\"Azul\"\nOS_NAME=\"Linux\"\n");
    // Windows JDKs have Windows line endings.
    Path windows = Files.createDirectories(tmp.resolve("windows"));
    Files.writeString(windows.resolve("release"), "OS_NAME=\"Windows\"\r\nOS_ARCH=\"x86_64\"\r\n");
    Path unknown = Files.createDirectories(tmp.resolve("unknown"));
    Files.writeString(unknown.resolve("release"), "JAVA_VERSION=\"27\"\n");

    assertThat(MinimizeJdk.targetOs(linux)).isEqualTo("Linux");
    assertThat(MinimizeJdk.targetOs(windows)).isEqualTo("Windows");
    assertThrows(MinimizeJdkException.class, () -> MinimizeJdk.targetOs(unknown));
  }

  @Test
  public void writeZip_writesSortedEntriesWithModesAndFixedTimestamps() throws Exception {
    Path dir = Files.createDirectories(tmp.resolve("reduced"));
    Files.createDirectories(dir.resolve("lib/security"));
    Files.createDirectories(dir.resolve("bin"));
    Files.writeString(dir.resolve("bin/java"), "java");
    Files.writeString(dir.resolve("lib/modules"), "modules ".repeat(1000));
    Files.writeString(dir.resolve("release"), "JAVA_VERSION=\"27\"");
    Files.createFile(dir.resolve("lib/security/blocked.certs"));
    if (POSIX) {
      Files.setPosixFilePermissions(dir, perms("rwxr-xr-x"));
      Files.setPosixFilePermissions(dir.resolve("bin/java"), perms("rwxr-xr-x"));
      Files.setPosixFilePermissions(dir.resolve("release"), perms("rw-r--r--"));
    }
    Path output = tmp.resolve("reduced.zip");

    MinimizeJdk.writeZip(dir, "reduced", output);

    Map<String, ZipArchiveEntry> entries = new LinkedHashMap<>();
    try (ZipFile zip = ZipFile.builder().setPath(output).get()) {
      for (ZipArchiveEntry entry : Collections.list(zip.getEntriesInPhysicalOrder())) {
        entries.put(entry.getName(), entry);
      }
      assertThat(new String(zip.getInputStream(entries.get("reduced/lib/modules")).readAllBytes()))
          .isEqualTo("modules ".repeat(1000));
    }
    assertThat(entries.keySet())
        .containsExactly(
            "reduced/",
            "reduced/bin/",
            "reduced/bin/java",
            "reduced/lib/",
            "reduced/lib/modules",
            "reduced/lib/security/",
            "reduced/lib/security/blocked.certs",
            "reduced/release")
        .inOrder();
    assertThat(entries.get("reduced/").isDirectory()).isTrue();
    assertThat(entries.get("reduced/lib/modules").getMethod()).isEqualTo(ZipArchiveEntry.DEFLATED);
    assertThat(entries.get("reduced/lib/modules").getCompressedSize()).isLessThan(8000);
    assertThat(entries.get("reduced/bin/java").getMethod()).isEqualTo(ZipArchiveEntry.STORED);
    assertThat(entries.get("reduced/lib/security/blocked.certs").getSize()).isEqualTo(0);
    assertThat(entries.get("reduced/lib/security/blocked.certs").getMethod())
        .isEqualTo(ZipArchiveEntry.STORED);
    assertThat(Files.exists(tmp.resolve("reduced.zip.deflated"))).isFalse();
    for (ZipArchiveEntry entry : entries.values()) {
      assertThat(entry.getPlatform()).isEqualTo(ZipArchiveEntry.PLATFORM_UNIX);
      assertThat(entry.getTime()).isEqualTo(entries.get("reduced/").getTime());
    }
    assertThat(entries.get("reduced/").getUnixMode()).isEqualTo(040755);
    assertThat(entries.get("reduced/bin/java").getUnixMode()).isEqualTo(0100755);
    if (POSIX) {
      assertThat(entries.get("reduced/release").getUnixMode()).isEqualTo(0100644);
    }
  }

  @Test
  public void findAliases_matchesSha256Fingerprints() throws Exception {
    Path cacerts = tmp.resolve("cacerts");
    for (String alias : List.of("first", "second", "third")) {
      runKeytool(
          "-genkeypair",
          "-keyalg",
          "EC",
          "-alias",
          alias,
          "-dname",
          "CN=" + alias,
          "-keystore",
          cacerts.toString(),
          "-storepass",
          "changeit");
    }
    KeyStore keyStore = KeyStore.getInstance(cacerts.toFile(), "changeit".toCharArray());
    // The same certificate can be in a truststore under more than one alias.
    keyStore.setCertificateEntry("third-copy", keyStore.getCertificate("third"));
    try (OutputStream out = Files.newOutputStream(cacerts)) {
      keyStore.store(out, "changeit".toCharArray());
    }
    String first = sha256(keyStore.getCertificate("first").getEncoded());
    String third = sha256(keyStore.getCertificate("third").getEncoded());

    assertThat(MinimizeJdk.findAliases(cacerts, List.of(third, "00".repeat(32), first)))
        .containsExactly("third", "third-copy", "first");
  }

  private static String sha256(byte[] data) throws Exception {
    return HexFormat.of()
        .withUpperCase()
        .formatHex(MessageDigest.getInstance("SHA-256").digest(data));
  }

  private static void runKeytool(String... args) throws Exception {
    List<String> command = new ArrayList<>();
    command.add(Path.of(System.getProperty("java.home"), "bin", "keytool").toString());
    command.addAll(List.of(args));
    Process process = new ProcessBuilder(command).inheritIO().start();
    assertThat(process.waitFor()).isEqualTo(0);
  }

  // Helpers to create archives.

  private record Entry(String name, byte[] content, int mode, String linkTarget, boolean hard) {}

  private static Entry file(String name, String content, int mode) {
    return new Entry(name, content.getBytes(UTF_8), mode, null, false);
  }

  private static Entry dir(String name) {
    return new Entry(name, null, 0755, null, false);
  }

  private static Entry symlink(String name, String target) {
    return new Entry(name, null, 0777, target, false);
  }

  private static Entry hardLink(String name, String target) {
    return new Entry(name, null, 0644, target, true);
  }

  private static void writeTar(Path path, boolean gzip, List<Entry> entries) throws IOException {
    try (OutputStream file = Files.newOutputStream(path);
        OutputStream out = gzip ? new GZIPOutputStream(file) : file;
        TarArchiveOutputStream tar = new TarArchiveOutputStream(out)) {
      for (Entry e : entries) {
        TarArchiveEntry entry;
        if (e.linkTarget() != null) {
          entry =
              new TarArchiveEntry(
                  e.name(), e.hard() ? TarArchiveEntry.LF_LINK : TarArchiveEntry.LF_SYMLINK);
          entry.setLinkName(e.linkTarget());
        } else {
          entry = new TarArchiveEntry(e.name());
          if (e.content() != null) {
            entry.setSize(e.content().length);
          }
        }
        entry.setMode((entry.getMode() & ~0777) | e.mode());
        tar.putArchiveEntry(entry);
        if (e.content() != null) {
          tar.write(e.content());
        }
        tar.closeArchiveEntry();
      }
    }
  }

  private static void writeZip(Path path, List<Entry> entries) throws IOException {
    try (ZipArchiveOutputStream zip = new ZipArchiveOutputStream(path)) {
      for (Entry e : entries) {
        ZipArchiveEntry entry = new ZipArchiveEntry(e.name());
        byte[] content = e.content();
        if (e.linkTarget() != null) {
          entry.setUnixMode(0120000 | e.mode());
          content = e.linkTarget().getBytes(UTF_8);
        } else if (content != null) {
          entry.setUnixMode(0100000 | e.mode());
        } else {
          entry.setUnixMode(040000 | e.mode());
        }
        zip.putArchiveEntry(entry);
        if (content != null) {
          zip.write(content);
        }
        zip.closeArchiveEntry();
      }
    }
  }

  private static String mode(Path path) throws IOException {
    return PosixFilePermissions.toString(Files.getPosixFilePermissions(path));
  }

  private static Set<PosixFilePermission> perms(String perms) {
    return PosixFilePermissions.fromString(perms);
  }
}
