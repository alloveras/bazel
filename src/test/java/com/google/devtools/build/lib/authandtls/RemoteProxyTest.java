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

package com.google.devtools.build.lib.authandtls;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertThrows;

import com.google.auth.Credentials;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import java.io.IOException;
import java.net.URI;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class RemoteProxyTest {

  @Test
  public void unset() throws Exception {
    assertThat(RemoteProxy.parse(null)).isNull();
    assertThat(RemoteProxy.parse("")).isNull();
  }

  @Test
  public void unix() throws Exception {
    assertThat(RemoteProxy.parse("unix:/tmp/a.sock"))
        .isEqualTo(new RemoteProxy.Unix("/tmp/a.sock"));
    assertThat(RemoteProxy.parse("unix:///tmp/a.sock"))
        .isEqualTo(new RemoteProxy.Unix("/tmp/a.sock"));
  }

  @Test
  public void http() throws Exception {
    assertThat(RemoteProxy.parse("http://localhost:5443"))
        .isEqualTo(new RemoteProxy.Http("localhost", 5443, null, null));
    assertThat(RemoteProxy.parse("http://proxy.example.com"))
        .isEqualTo(new RemoteProxy.Http("proxy.example.com", 80, null, null));
    assertThat(RemoteProxy.parse("http://proxy.example.com:3128/"))
        .isEqualTo(new RemoteProxy.Http("proxy.example.com", 3128, null, null));
    assertThat(RemoteProxy.parse("HTTP://[::1]:3128"))
        .isEqualTo(new RemoteProxy.Http("[::1]", 3128, null, null));
  }

  @Test
  public void http_credentials() throws Exception {
    assertThat(RemoteProxy.parse("http://alice:s%3Acr%40t+1@proxy:3128"))
        .isEqualTo(new RemoteProxy.Http("proxy", 3128, "alice", "s:cr@t+1"));
    assertThat(RemoteProxy.parse("http://alice@proxy:3128"))
        .isEqualTo(new RemoteProxy.Http("proxy", 3128, "alice", null));
  }

  @Test
  public void http_toStringRedactsTheCredentials() throws Exception {
    assertThat(RemoteProxy.parse("http://alice:secret@proxy:3128").toString())
        .isEqualTo("http://[redacted]@proxy:3128");
    assertThat(RemoteProxy.parse("http://proxy:3128").toString()).isEqualTo("http://proxy:3128");
  }

  @Test
  public void unsupported() {
    assertUnsupported("https://proxy:3128", "proxies with the 'https' scheme are not supported");
    assertUnsupported("socks5://proxy:1080", "proxies with the 'socks5' scheme are not supported");
    assertUnsupported("proxy:3128", "missing 'http://'");
    assertUnsupported("localhost", "missing 'http://'");
    assertUnsupported("http://", "Remote proxy unsupported");
    assertUnsupported("http://proxy:3128/path", "can't have a path, query or fragment");
  }

  @Test
  public void unsupported_redactsTheCredentials() {
    assertRedacted("https://alice:s3cret@proxy:1", "'https://[redacted]@proxy:1'");
    // A URI without a host, whose credentials getUserInfo() doesn't return.
    assertRedacted("https://alice:s3cret@/", "'https://[redacted]@/'");
    // Without "http://", "alice" parses as the scheme.
    assertRedacted("alice:s3cret@proxy:3128", "'[redacted]@proxy:3128'");
  }

  @Test
  public void unsupported_malformedUrl_doesNotEchoTheInput() {
    IOException e =
        assertThrows(IOException.class, () -> RemoteProxy.parse("http://alice:s3 cret@proxy:1"));
    assertThat(e).hasMessageThat().contains("Illegal character in authority at index 15");
    assertThat(e).hasMessageThat().contains("'[redacted]@proxy:1'");
    assertThat(e).hasMessageThat().doesNotContain("alice");
    assertThat(e).hasMessageThat().doesNotContain("s3");
    // The URISyntaxException's message has the whole input, so it mustn't be the cause.
    assertThat(e).hasCauseThat().isNull();
  }

  private static void assertRedacted(String value, String shown) {
    IOException e = assertThrows(IOException.class, () -> RemoteProxy.parse(value));
    assertThat(e).hasMessageThat().contains(shown);
    assertThat(e).hasMessageThat().doesNotContain("alice");
    assertThat(e).hasMessageThat().doesNotContain("s3cret");
  }

  private static void assertUnsupported(String value, String message) {
    IOException e = assertThrows(IOException.class, () -> RemoteProxy.parse(value));
    assertThat(e).hasMessageThat().contains(message);
  }

  /** Credentials that return fixed headers for one URI. */
  private static Credentials headersFor(URI uri, Map<String, List<String>> headers) {
    return new Credentials() {
      @Override
      public String getAuthenticationType() {
        return "test";
      }

      @Override
      public Map<String, List<String>> getRequestMetadata(URI requested) {
        return requested.equals(uri) ? headers : ImmutableMap.of();
      }

      @Override
      public boolean hasRequestMetadata() {
        return true;
      }

      @Override
      public boolean hasRequestMetadataOnly() {
        return true;
      }

      @Override
      public void refresh() {}
    };
  }

  @Test
  public void proxyCredentials_useOnlyProxyAuthorization() throws Exception {
    URI proxy = URI.create("http://proxy:3128");
    assertThat(
            ProxyCredentials.fromCredentials(
                    headersFor(
                        proxy,
                        ImmutableMap.of(
                            "Authorization", ImmutableList.of("Bearer not-for-the-proxy"),
                            "proxy-authorization", ImmutableList.of("Bearer for-the-proxy"))))
                .proxyAuthorization(proxy))
        .isEqualTo("Bearer for-the-proxy");
    assertThat(
            ProxyCredentials.fromCredentials(
                    headersFor(
                        proxy,
                        ImmutableMap.of("Authorization", ImmutableList.of("Bearer not-for-it"))))
                .proxyAuthorization(proxy))
        .isNull();
  }

  @Test
  public void http_uriHasNoCredentials() throws Exception {
    assertThat(((RemoteProxy.Http) RemoteProxy.parse("http://alice:pw@proxy:3128")).uri())
        .isEqualTo(URI.create("http://proxy:3128"));
    assertThat(((RemoteProxy.Http) RemoteProxy.parse("http://proxy")).uri())
        .isEqualTo(URI.create("http://proxy:80"));
  }

  @Test
  public void http_proxyAuthorization_urlCredentialsWinOverTheHelper() throws Exception {
    ProxyCredentials helper = uri -> "Basic " + base64("helper:pw");
    assertThat(
            ((RemoteProxy.Http) RemoteProxy.parse("http://alice:secret@proxy:3128"))
                .proxyAuthorization(helper))
        .isEqualTo("Basic " + base64("alice:secret"));
    assertThat(
            ((RemoteProxy.Http) RemoteProxy.parse("http://proxy:3128")).proxyAuthorization(helper))
        .isEqualTo("Basic " + base64("helper:pw"));
    assertThat(
            ((RemoteProxy.Http) RemoteProxy.parse("http://proxy:3128"))
                .proxyAuthorization(ProxyCredentials.NONE))
        .isNull();
  }

  private static String base64(String value) {
    return Base64.getEncoder().encodeToString(value.getBytes(UTF_8));
  }
}
