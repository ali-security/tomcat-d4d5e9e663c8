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
package org.apache.tomcat.util.net;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;

/*
 * The OpenSSL FFM implementation must refuse to start, as the other TLS implementations do, when the configured
 * certificate revocation list(s) cannot be loaded rather than just logging an error and continuing.
 */
public class TestCrlSupportLoadFailure extends TomcatBaseTest {

    private static final String FFM_SSL_IMPLEMENTATION_NAME =
            "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";


    @Override
    public void setUp() throws Exception {
        super.setUp();
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, FFM_SSL_IMPLEMENTATION_NAME, true);
        // Use OpenSSL trust so the CRL configuration is only processed by OpenSSL
        TesterSupport.configureClientCertContext(tomcat, true, TesterSupport.CLIENT_JKS);
    }


    @Test
    public void testValidCrlFile() throws Exception {
        getSslHostConfig().setCertificateRevocationListFile(new File(TesterSupport.POPULATED_CRL).getAbsolutePath());

        Tomcat tomcat = getTomcatInstance();
        tomcat.start();

        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
    }


    @Test
    public void testInvalidCrlFile() throws Exception {
        // OpenSSL is configured to load PEM encoded CRLs so a DER encoded CRL cannot be loaded
        File derCrl = new File(getTemporaryDirectory(), "populated-crl.der");
        addDeleteOnTearDown(derCrl);
        Files.write(derCrl.toPath(), pemToDer(new File(TesterSupport.POPULATED_CRL)));
        getSslHostConfig().setCertificateRevocationListFile(derCrl.getAbsolutePath());

        doTestStartFails(derCrl.getAbsolutePath());
    }


    @Test
    public void testInvalidCrlPath() throws Exception {
        // OpenSSL rejects an empty CRL directory
        getSslHostConfig().setCertificateRevocationListPath("");

        doTestStartFails("");
    }


    private void doTestStartFails(String crlLocation) {
        Tomcat tomcat = getTomcatInstance();
        try {
            tomcat.start();
            Assert.fail("Start should fail when the configured CRL [" + crlLocation + "] cannot be loaded");
        } catch (LifecycleException e) {
            Throwable rootCause = e;
            while (rootCause.getCause() != null) {
                rootCause = rootCause.getCause();
            }
            Assert.assertTrue(rootCause.toString(), rootCause instanceof IllegalArgumentException);
            Assert.assertTrue(rootCause.getMessage(), rootCause.getMessage().contains("[" + crlLocation + "]"));
        }
    }


    private SSLHostConfig getSslHostConfig() {
        return getTomcatInstance().getConnector().findSslHostConfigs()[0];
    }


    private static byte[] pemToDer(File pemFile) throws Exception {
        StringBuilder base64 = new StringBuilder();
        for (String line : Files.readAllLines(pemFile.toPath(), StandardCharsets.US_ASCII)) {
            if (!line.startsWith("-----")) {
                base64.append(line.trim());
            }
        }
        return Base64.getDecoder().decode(base64.toString());
    }
}
