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
package org.apache.tomcat.util.http.fileupload;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.http.fileupload.FileUploadBase.FileUploadIOException;
import org.apache.tomcat.util.http.fileupload.FileUploadBase.SizeLimitExceededException;
import org.apache.tomcat.util.http.fileupload.MultipartStream.MalformedStreamException;
import org.apache.tomcat.util.http.fileupload.disk.DiskFileItemFactory;

/**
 * Verifies the per part header size limit added for CVE-2025-48976: the
 * headers of an individual part of a multipart request are limited to
 * {@link FileUploadBase#DEFAULT_PART_HEADER_SIZE_MAX} bytes by default so that
 * a client cannot force the server to buffer large part headers.
 */
public class TestMultipartStreamPartHeaderSizeMax {

    private static final String CRLF = "\r\n";

    private static final String BOUNDARY = "---1234";


    @Test
    public void testDefaults() {
        Assert.assertEquals(512, FileUploadBase.DEFAULT_PART_HEADER_SIZE_MAX);
        Assert.assertEquals(FileUploadBase.DEFAULT_PART_HEADER_SIZE_MAX,
                new FileUpload().getPartHeaderSizeMax());
        Assert.assertEquals(FileUploadBase.DEFAULT_PART_HEADER_SIZE_MAX,
                newMultipartStream(new byte[0]).getPartHeaderSizeMax());
    }


    @Test
    public void testReadHeadersDefaultLimitExceeded() throws Exception {
        MultipartStream ms = newMultipartStream(buildPart(1024));
        Assert.assertTrue(ms.skipPreamble());
        try {
            ms.readHeaders();
            Assert.fail("Expected FileUploadIOException");
        } catch (FileUploadIOException e) {
            Throwable cause = e.getCause();
            Assert.assertTrue(String.valueOf(cause), cause instanceof SizeLimitExceededException);
            Assert.assertEquals(FileUploadBase.DEFAULT_PART_HEADER_SIZE_MAX,
                    ((SizeLimitExceededException) cause).getPermittedSize());
        }
    }


    @Test
    public void testReadHeadersUnderDefaultLimit() throws Exception {
        MultipartStream ms = newMultipartStream(buildPart(100));
        Assert.assertTrue(ms.skipPreamble());
        String headers = ms.readHeaders();
        Assert.assertTrue(headers, headers.startsWith("Content-Disposition: form-data; name=\"field\""));
        Assert.assertTrue(headers, headers.endsWith(CRLF + CRLF));
    }


    @Test
    public void testReadHeadersCustomLimitExceeded() throws Exception {
        MultipartStream ms = newMultipartStream(buildPart(100));
        ms.setPartHeaderSizeMax(64);
        Assert.assertTrue(ms.skipPreamble());
        try {
            ms.readHeaders();
            Assert.fail("Expected FileUploadIOException");
        } catch (FileUploadIOException e) {
            Throwable cause = e.getCause();
            Assert.assertTrue(String.valueOf(cause), cause instanceof SizeLimitExceededException);
            Assert.assertEquals(64, ((SizeLimitExceededException) cause).getPermittedSize());
        }
    }


    @Test
    public void testReadHeadersNoLimit() throws Exception {
        MultipartStream ms = newMultipartStream(buildPart(2048));
        ms.setPartHeaderSizeMax(-1);
        Assert.assertTrue(ms.skipPreamble());
        String headers = ms.readHeaders();
        Assert.assertTrue(headers.length() > 2048);
    }


    @Test
    public void testParseRequestDefaultLimitExceeded() throws Exception {
        FileUpload upload = new FileUpload(new DiskFileItemFactory());
        upload.setFileSizeMax(-1);
        upload.setSizeMax(-1);
        try {
            upload.parseRequest(newContext(buildRequest(1024)));
            Assert.fail("Expected SizeLimitExceededException");
        } catch (SizeLimitExceededException e) {
            Assert.assertEquals(FileUploadBase.DEFAULT_PART_HEADER_SIZE_MAX, e.getPermittedSize());
        }
    }


    @Test
    public void testParseRequestUnderDefaultLimit() throws Exception {
        FileUpload upload = new FileUpload(new DiskFileItemFactory());
        List<FileItem> items = upload.parseRequest(newContext(buildRequest(100)));
        Assert.assertEquals(2, items.size());
    }


    @Test
    public void testParseRequestNoLimit() throws Exception {
        FileUpload upload = new FileUpload(new DiskFileItemFactory());
        upload.setPartHeaderSizeMax(-1);
        List<FileItem> items = upload.parseRequest(newContext(buildRequest(2048)));
        Assert.assertEquals(2, items.size());
    }


    /*
     * Based on SizesTest.testPartHeaderSizeMaxLimit() from Apache Commons
     * FileUpload.
     */
    @Test
    public void testPartHeaderSizeMaxLimit() throws Exception {
        final String request =
            "-----1234\r\n" +
            "Content-Disposition: form-data; name=\"file1\"; filename=\"foo1.tab\"\r\n" +
            "Content-Type: text/whatever\r\n" +
            "Content-Length: 10\r\n" +
            "\r\n" +
            "This is the content of the file\n" +
            "\r\n" +
            "-----1234\r\n" +
            "Content-Disposition: form-data; name=\"file2\"; filename=\"foo2.tab\"\r\n" +
            "Content-Type: text/whatever\r\n" +
            "\r\n" +
            "This is the content of the file\n" +
            "\r\n" +
            "-----1234--\r\n";

        FileUpload upload = new FileUpload(new DiskFileItemFactory());
        upload.setFileSizeMax(-1);
        upload.setSizeMax(-1);
        upload.setPartHeaderSizeMax(100);

        try {
            upload.parseRequest(newContext(request.getBytes(StandardCharsets.US_ASCII)));
            Assert.fail("Expected exception.");
        } catch (SizeLimitExceededException e) {
            Assert.assertEquals(100, e.getPermittedSize());
        }
    }


    /*
     * Based on MultipartStreamTest.testMalformedUploadTruncatedHeadersOnBoundary()
     * from Apache Commons FileUpload.
     */
    @Test
    public void testMalformedUploadTruncatedHeadersOnBoundary() throws Exception {
        final StringBuilder request = new StringBuilder(
            "-----1234\r\n" +
            "Content-Disposition: form-data; name=\"file1\"; filename=\"foo1.tab\"\r\n" +
            "Content-Type: text/whatever\r\n" +
            "Content-Length: 10\r\n" +
            "X-Padding: ");
        int paddingLength = MultipartStream.DEFAULT_BUFSIZE - request.length();
        for (int i = 0; i < paddingLength; i++) {
            request.append('x');
        }

        FileUpload upload = new FileUpload(new DiskFileItemFactory());
        upload.setFileSizeMax(-1);
        upload.setSizeMax(-1);
        upload.setPartHeaderSizeMax(-1);

        try {
            upload.parseRequest(newContext(request.toString().getBytes(StandardCharsets.US_ASCII)));
            Assert.fail("Expected exception.");
        } catch (FileUploadException e) {
            // Expected
            Assert.assertTrue(String.valueOf(e.getCause()), e.getCause() instanceof MalformedStreamException);
        }
    }


    private static MultipartStream newMultipartStream(byte[] body) {
        return new MultipartStream(new ByteArrayInputStream(body),
                BOUNDARY.getBytes(StandardCharsets.ISO_8859_1), MultipartStream.DEFAULT_BUFSIZE, null);
    }


    private static void appendPart(StringBuilder sb, String name, int headerPadding) {
        sb.append("--").append(BOUNDARY).append(CRLF);
        sb.append("Content-Disposition: form-data; name=\"").append(name).append('\"').append(CRLF);
        sb.append("X-Padding: ");
        for (int i = 0; i < headerPadding; i++) {
            sb.append('x');
        }
        sb.append(CRLF).append(CRLF);
        sb.append("value").append(CRLF);
    }


    private static byte[] buildPart(int headerPadding) {
        StringBuilder sb = new StringBuilder();
        appendPart(sb, "field", headerPadding);
        sb.append("--").append(BOUNDARY).append("--").append(CRLF);
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }


    private static byte[] buildRequest(int headerPadding) {
        StringBuilder sb = new StringBuilder();
        appendPart(sb, "small", 10);
        appendPart(sb, "large", headerPadding);
        sb.append("--").append(BOUNDARY).append("--").append(CRLF);
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }


    private static UploadContext newContext(final byte[] body) {
        return new UploadContext() {
            @Override
            public String getCharacterEncoding() {
                return StandardCharsets.ISO_8859_1.name();
            }

            @Override
            public String getContentType() {
                return "multipart/form-data; boundary=" + BOUNDARY;
            }

            @Override
            public InputStream getInputStream() {
                return new ByteArrayInputStream(body);
            }

            @Override
            public long contentLength() {
                return body.length;
            }
        };
    }
}
