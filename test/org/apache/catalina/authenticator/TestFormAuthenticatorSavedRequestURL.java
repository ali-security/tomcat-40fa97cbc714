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
package org.apache.catalina.authenticator;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/**
 * CVE-2023-41080: the saved request URL used for the post-login redirect must
 * never be protocol relative.
 */
public class TestFormAuthenticatorSavedRequestURL {

    private static String savedRequestURL(String uri, String query) {
        Session session = new StandardSession(null);
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(uri);
        saved.setQueryString(query);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);
        return new FormAuthenticator().savedRequestURL(session);
    }

    @Test
    public void testNoSavedRequest() {
        Assert.assertNull(new FormAuthenticator().savedRequestURL(new StandardSession(null)));
    }

    @Test
    public void testNormalPath() {
        Assert.assertEquals("/app/page", savedRequestURL("/app/page", null));
    }

    @Test
    public void testNormalPathWithQuery() {
        Assert.assertEquals("/app/page?a=b", savedRequestURL("/app/page", "a=b"));
    }

    @Test
    public void testProtocolRelative() {
        Assert.assertEquals("/evil.example/", savedRequestURL("//evil.example/", null));
    }

    @Test
    public void testManyLeadingSlashes() {
        Assert.assertEquals("/evil.example/x?q=1", savedRequestURL("////evil.example/x", "q=1"));
    }

    @Test
    public void testRoot() {
        Assert.assertEquals("/", savedRequestURL("/", null));
    }
}
