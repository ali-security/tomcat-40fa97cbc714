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

import java.util.Map;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.message.AuthException;
import javax.security.auth.message.AuthStatus;
import javax.security.auth.message.MessageInfo;
import javax.security.auth.message.config.AuthConfigFactory;
import javax.security.auth.message.config.AuthConfigProvider;
import javax.security.auth.message.config.ClientAuthConfig;
import javax.security.auth.message.config.ServerAuthConfig;
import javax.security.auth.message.config.ServerAuthContext;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.LoginConfig;

/*
 * When the JASPIC ServerAuthContext throws an AuthException the request must
 * not be processed and an error status must be returned rather than an empty
 * 200 response.
 */
public class TestJaspicAuthException extends TomcatBaseTest {

    @Test
    public void testAuthExceptionReturns500() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "hello", new HelloWorldServlet());
        ctx.addServletMappingDecoded("/", "hello");

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);
        ctx.getPipeline().addValve(new BasicAuthenticator());

        // The provider has to be registered before the first request as the
        // authenticator caches the result of the provider look-up
        AuthConfigFactory factory = AuthConfigFactory.getFactory();
        String registrationID = factory.registerConfigProvider(
                new FailingAuthConfigProvider(), "HttpServlet", null, "Test");
        try {
            tomcat.start();

            ByteChunk res = new ByteChunk();
            int rc = getUrl("http://localhost:" + getPort() + "/", res, null);

            Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
            // The response body may be empty (in which case it is null)
            String body = res.toString();
            Assert.assertTrue(body, body == null || !body.contains(HelloWorldServlet.RESPONSE_TEXT));
        } finally {
            factory.removeRegistration(registrationID);
        }
    }


    private static class FailingAuthConfigProvider implements AuthConfigProvider {

        @Override
        public ClientAuthConfig getClientAuthConfig(String layer, String appContext,
                CallbackHandler handler) throws AuthException {
            return null;
        }

        @Override
        public ServerAuthConfig getServerAuthConfig(String layer, String appContext,
                CallbackHandler handler) throws AuthException {
            return new FailingServerAuthConfig(layer, appContext);
        }

        @Override
        public void refresh() {
            // NO-OP
        }
    }


    private static class FailingServerAuthConfig implements ServerAuthConfig {

        private final String layer;
        private final String appContext;

        FailingServerAuthConfig(String layer, String appContext) {
            this.layer = layer;
            this.appContext = appContext;
        }

        @Override
        public String getMessageLayer() {
            return layer;
        }

        @Override
        public String getAppContext() {
            return appContext;
        }

        @Override
        public String getAuthContextID(MessageInfo messageInfo) {
            return messageInfo.toString();
        }

        @Override
        public void refresh() {
            // NO-OP
        }

        @Override
        public boolean isProtected() {
            return false;
        }

        @SuppressWarnings("rawtypes") // JASPIC API uses raw types
        @Override
        public ServerAuthContext getAuthContext(String authContextID, Subject serviceSubject,
                Map properties) throws AuthException {
            return new FailingServerAuthContext();
        }
    }


    private static class FailingServerAuthContext implements ServerAuthContext {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject,
                Subject serviceSubject) throws AuthException {
            throw new AuthException("Simulated authentication failure");
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject)
                throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject)
                throws AuthException {
            // NO-OP
        }
    }
}
