/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.ssi;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;

/*
 * CVE-2019-0221: the output of the SSI printenv command must be encoded so
 * that user provided data (query string, request headers) cannot be used to
 * inject markup into the response.
 */
public class TestSSIPrintenv extends TomcatBaseTest {

    private static final String QUERY_PAYLOAD = "<script>alert('query')</script>";
    private static final String USER_AGENT_PAYLOAD = "<script>alert('ua')</script>";
    private static final String REFERER_PAYLOAD = "\"><script>alert('referer')</script>";

    @Test
    public void testPrintenvOutputIsEncoded() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        File appDir = new File(getTemporaryDirectory(), "ssi-printenv");
        Assert.assertTrue(appDir.mkdirs());
        addDeleteOnTearDown(appDir);
        Files.write(new File(appDir, "printenv.shtml").toPath(),
                "<html><body><pre><!--#printenv --></pre></body></html>".getBytes(
                        StandardCharsets.ISO_8859_1));

        Context ctx = tomcat.addWebapp(null, "/test", appDir.getAbsolutePath());

        // SSI requires a privileged Context
        ctx.setPrivileged(true);

        FilterDef ssiFilter = new FilterDef();
        ssiFilter.setFilterName("ssiFilter");
        ssiFilter.setFilterClass(SSIFilter.class.getName());
        FilterMap ssiFilterMap = new FilterMap();
        ssiFilterMap.setFilterName("ssiFilter");
        ssiFilterMap.addURLPatternDecoded("*.shtml");
        ctx.addFilterDef(ssiFilter);
        ctx.addFilterMap(ssiFilterMap);

        ctx.addMimeMapping("shtml", "text/x-server-parsed-html");

        tomcat.start();

        Map<String,List<String>> reqHead = new HashMap<>();
        List<String> userAgent = new ArrayList<>();
        userAgent.add(USER_AGENT_PAYLOAD);
        reqHead.put("User-Agent", userAgent);
        List<String> referer = new ArrayList<>();
        referer.add(REFERER_PAYLOAD);
        reqHead.put("Referer", referer);

        ByteChunk body = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() +
                "/test/printenv.shtml?%3Cscript%3Ealert('query')%3C/script%3E",
                body, reqHead, null);

        Assert.assertEquals(200, rc);

        String text = body.toString();

        // The raw payloads must never be echoed back
        Assert.assertFalse(text, text.contains("<script>"));
        Assert.assertFalse(text, text.contains(QUERY_PAYLOAD));
        Assert.assertFalse(text, text.contains(USER_AGENT_PAYLOAD));
        Assert.assertFalse(text, text.contains(REFERER_PAYLOAD));

        // The values must be present, HTML encoded
        Assert.assertTrue(text, text.contains("QUERY_STRING_UNESCAPED=" +
                "&lt;script&gt;alert(&#39;query&#39;)&lt;&#47;script&gt;"));
        Assert.assertTrue(text, text.contains("HTTP_USER_AGENT=" +
                "&lt;script&gt;alert(&#39;ua&#39;)&lt;&#47;script&gt;"));
        Assert.assertTrue(text, text.contains("HTTP_REFERER=" +
                "&quot;&gt;&lt;script&gt;alert(&#39;referer&#39;)&lt;&#47;script&gt;"));
    }
}
