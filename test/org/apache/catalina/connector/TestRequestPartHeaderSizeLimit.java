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
package org.apache.catalina.connector;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.servlet.MultipartConfigElement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests that the size of the headers of an individual part of a multipart
 * request is limited (CVE-2025-48976). Previously each part could provide up
 * to 10 kilobytes of headers which allowed a client to force the server to
 * buffer a large amount of header data for each part of a request.
 */
public class TestRequestPartHeaderSizeLimit extends TomcatBaseTest {

    private static final String CRLF = "\r\n";

    private static final String BOUNDARY = "TomcatPartHeaderBoundary";

    @Test
    public void testOversizedPartHeadersRejected() throws Exception {
        StringBuilder body = new StringBuilder();
        addField(body, "p0", 0);
        addField(body, "p1", 1024);
        endBody(body);

        String response = doMultipartRequest(toBytes(body));

        Assert.assertEquals(response, "getParts=IllegalStateException",
                getField(response, "getParts"));
        Assert.assertEquals(response, "cause=SizeLimitExceededException",
                getField(response, "cause"));
    }

    @Test
    public void testPartHeadersUnderLimitAccepted() throws Exception {
        StringBuilder body = new StringBuilder();
        addField(body, "p0", 0);
        addField(body, "p1", 256);
        endBody(body);

        String response = doMultipartRequest(toBytes(body));

        Assert.assertEquals(response, "getParts=2", getField(response, "getParts"));
    }

    private String doMultipartRequest(byte[] body) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", TEMP_DIR);
        Wrapper w = Tomcat.addServlet(ctx, "parts", new PartsServlet());
        w.setMultipartConfigElement(new MultipartConfigElement(
                getTemporaryDirectory().getAbsolutePath(), -1, -1, 1024));
        ctx.addServletMappingDecoded("/parts", "parts");

        tomcat.start();

        Map<String,List<String>> reqHead = new HashMap<>();
        reqHead.put("Content-Type",
                Collections.singletonList("multipart/form-data; boundary=" + BOUNDARY));

        ByteChunk out = new ByteChunk();
        int rc = postUrl(body, "http://localhost:" + getPort() + "/parts", out, reqHead, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        return out.toString();
    }

    private static void addField(StringBuilder body, String name, int headerPadding) {
        body.append("--").append(BOUNDARY).append(CRLF);
        body.append("Content-Disposition: form-data; name=\"").append(name).append('\"');
        body.append(CRLF);
        if (headerPadding > 0) {
            body.append("X-Padding: ");
            for (int i = 0; i < headerPadding; i++) {
                body.append('x');
            }
            body.append(CRLF);
        }
        body.append(CRLF);
        body.append("value-").append(name);
        body.append(CRLF);
    }

    private static void endBody(StringBuilder body) {
        body.append("--").append(BOUNDARY).append("--").append(CRLF);
    }

    private static byte[] toBytes(StringBuilder body) {
        return body.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    private static String getField(String response, String name) {
        for (String line : response.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith(name + "=")) {
                return trimmed;
            }
        }
        return name + "=<not reported>";
    }

    private static class PartsServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {

            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");

            PrintWriter out = resp.getWriter();

            try {
                out.println("getParts=" + req.getParts().size());
            } catch (IOException | IllegalStateException e) {
                out.println("getParts=" + e.getClass().getSimpleName());
                Throwable cause = e.getCause();
                out.println("cause=" +
                        (cause == null ? "null" : cause.getClass().getSimpleName()));
            }
        }
    }
}
