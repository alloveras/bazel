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

import com.google.auth.Credentials;
import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import javax.annotation.Nullable;

/**
 * Credentials for an HTTP proxy given to {@code --remote_proxy} or {@code --bes_proxy} without
 * credentials in its URL.
 *
 * <p>They come from {@code --credential_helper}. Bazel picks the helper by the proxy's host, as for
 * any URI, and asks it about {@code http://host:port}. The port is always included, so one helper
 * can tell proxies on the same host apart. Bazel sends only the {@code Proxy-Authorization} header
 * it returns: other headers, such as {@code Authorization}, never reach the proxy, so a helper that
 * returns credentials for every host can't leak them to it.
 */
@FunctionalInterface
public interface ProxyCredentials {

  /** No credentials. */
  ProxyCredentials NONE = proxyUri -> null;

  /** The header a credential helper returns for a proxy. */
  String PROXY_AUTHORIZATION = "Proxy-Authorization";

  /**
   * Returns the value of the {@code Proxy-Authorization} header for the proxy at {@code proxyUri},
   * or null if there are no credentials for it.
   */
  @Nullable
  String proxyAuthorization(URI proxyUri) throws IOException;

  /**
   * Returns proxy credentials from {@code credentials}' {@code Proxy-Authorization} header. {@code
   * credentials} should come from credential helpers only, without fallbacks such as Google
   * credentials, whose tokens are meant for other services.
   */
  static ProxyCredentials fromCredentials(Credentials credentials) {
    return proxyUri -> {
      Map<String, List<String>> headers = credentials.getRequestMetadata(proxyUri);
      if (headers == null) {
        return null;
      }
      for (Map.Entry<String, List<String>> header : headers.entrySet()) {
        if (header.getKey().equalsIgnoreCase(PROXY_AUTHORIZATION)
            && header.getValue() != null
            && !header.getValue().isEmpty()) {
          return header.getValue().get(0);
        }
      }
      return null;
    };
  }
}
