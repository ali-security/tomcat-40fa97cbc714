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

import java.io.IOException;
import java.util.Collections;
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
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.realm.GenericPrincipal;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.descriptor.web.LoginConfig;

/*
 * CVE-2026-116561. When the JASPIC ServerAuthContext throws an AuthException
 * from secureResponse() during HttpServletRequest.authenticate(), the
 * authentication must be reported as failed and an internal server error (500)
 * returned. It must not be reported as successful.
 */
public class TestJaspicSecureResponseAuthException extends TomcatBaseTest {

    private static final String AUTHENTICATED = "AUTHENTICATED-OK";

    @Test
    public void testSecureResponseAuthExceptionFailsAuthenticate() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "auth", new AuthenticateServlet());
        ctx.addServletMappingDecoded("/", "auth");

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);
        ctx.getPipeline().addValve(new BasicAuthenticator());

        // The provider has to be registered before the first request as the
        // authenticator caches the result of the provider look-up
        AuthConfigFactory factory = AuthConfigFactory.getFactory();
        String registrationID = factory.registerConfigProvider(
                new SecureResponseFailingAuthConfigProvider(), "HttpServlet", null, "Test");
        try {
            tomcat.start();

            ByteChunk res = new ByteChunk();
            int rc = getUrl("http://localhost:" + getPort() + "/", res, null);

            // The response body may be empty (in which case it is null)
            String body = res.toString();
            Assert.assertTrue(body, body == null || !body.contains(AUTHENTICATED));
            Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        } finally {
            factory.removeRegistration(registrationID);
        }
    }


    private static class AuthenticateServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            if (req.authenticate(resp)) {
                resp.setContentType("text/plain");
                resp.getWriter().print(AUTHENTICATED);
            }
        }
    }


    private static class SecureResponseFailingAuthConfigProvider implements AuthConfigProvider {

        @Override
        public ClientAuthConfig getClientAuthConfig(String layer, String appContext,
                CallbackHandler handler) throws AuthException {
            return null;
        }

        @Override
        public ServerAuthConfig getServerAuthConfig(String layer, String appContext,
                CallbackHandler handler) throws AuthException {
            return new SecureResponseFailingServerAuthConfig(layer, appContext);
        }

        @Override
        public void refresh() {
            // NO-OP
        }
    }


    private static class SecureResponseFailingServerAuthConfig implements ServerAuthConfig {

        private final String layer;
        private final String appContext;

        SecureResponseFailingServerAuthConfig(String layer, String appContext) {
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
            return new SecureResponseFailingServerAuthContext();
        }
    }


    private static class SecureResponseFailingServerAuthContext implements ServerAuthContext {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject,
                Subject serviceSubject) throws AuthException {
            clientSubject.getPrivateCredentials().add(
                    new GenericPrincipal("user", "password", Collections.<String>emptyList()));
            return AuthStatus.SUCCESS;
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject)
                throws AuthException {
            throw new AuthException("Simulated secureResponse failure");
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject)
                throws AuthException {
            // NO-OP
        }
    }
}
