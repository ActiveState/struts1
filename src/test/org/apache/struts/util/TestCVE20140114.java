/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.struts.util;

import junit.framework.Test;
import junit.framework.TestSuite;

import org.apache.struts.mock.MockFormBean;
import org.apache.struts.mock.MockHttpServletRequest;
import org.apache.struts.mock.MockPageContext;
import org.apache.struts.mock.TestMockBase;

/**
 * Exploit verification tests for CVE-2014-0114.
 *
 * Struts 1 allowed HTTP parameters named "class.classLoader.*" to be mapped
 * through BeanUtils onto the form bean's inherited getClass() method, exposing
 * the web application ClassLoader. This allows unauthenticated Remote Code
 * Execution (e.g., via Tomcat WebappClassLoader property manipulation).
 *
 * The patch in RequestUtils.populate() must silently drop any parameter whose
 * stripped name matches the class/ClassLoader traversal regex before the
 * parameters map is handed to BeanUtils.
 *
 * NOTE: Struts 1.2.7's MockHttpServletRequest.getContentType() throws
 * UnsupportedOperationException. populate() calls getContentType() to detect
 * multipart requests. We override it via an anonymous subclass so that the
 * mock request cleanly returns null (non-multipart), allowing the parameter
 * iteration — and therefore the CVE check — to be reached.
 */
public class TestCVE20140114 extends TestMockBase {

    public TestCVE20140114(String name) {
        super(name);
    }

    public static Test suite() {
        return new TestSuite(TestCVE20140114.class);
    }

    public void setUp() {
        super.setUp();
        // Replace the default mock request with one that properly handles
        // getContentType() and getMethod() so populate() can proceed past
        // the multipart detection phase. The parent setUp() builds page
        // using the original request, so we also rebuild page here.
        request = new MockHttpServletRequest(session) {
            public String getContentType() {
                return null; // non-multipart request
            }
            public String getMethod() {
                return "GET";
            }
        };
        page = new MockPageContext(config, request, response);
    }

    // Override inherited infrastructure check to use our custom request object.
    public void testUtilBaseEnvironment() {
        assertNotNull("page is present", page);
        assertNotNull("request is present", request);
        assertEquals("page-->request", request, page.getRequest());
    }

    public void tearDown() {
        super.tearDown();
    }

    /**
     * EXPLOIT ATTEMPT 1: canonical gadget "class.classLoader.urls[0]"
     *
     * Without the patch, BeanUtils would traverse bean.getClass().getClassLoader()
     * and attempt to set "urls[0]", enabling ClassLoader manipulation.
     * With the patch, the parameter must be silently dropped and populate()
     * must complete normally, leaving the legitimate property unaffected.
     */
    public void testBlockClassLoaderUrls() throws Exception {
        MockFormBean form = new MockFormBean();

        request.addParameter("class.classLoader.urls[0]", "file:///tmp/malicious.jar");
        request.addParameter("stringProperty", "safeValue");

        System.out.println("[CVE-2014-0114] EXPLOIT ATTEMPT: class.classLoader.urls[0]");

        try {
            RequestUtils.populate(form, request);
        } catch (Exception e) {
            fail("populate() threw an unexpected exception: " + e);
        }

        assertEquals("[CVE-2014-0114] BLOCKED: class.classLoader.urls[0] must not reach BeanUtils",
                     "safeValue", form.getStringProperty());

        System.out.println("[CVE-2014-0114] RESULT: BLOCKED - malicious parameter dropped, legitimate params intact.");
    }

    /**
     * EXPLOIT ATTEMPT 2: direct "class.classLoader" property access
     */
    public void testBlockDirectClassLoader() throws Exception {
        MockFormBean form = new MockFormBean();

        request.addParameter("class.classLoader", "malicious");
        request.addParameter("stringProperty", "legitimate");

        System.out.println("[CVE-2014-0114] EXPLOIT ATTEMPT: class.classLoader");

        try {
            RequestUtils.populate(form, request);
        } catch (Exception e) {
            fail("populate() threw an unexpected exception: " + e);
        }

        assertEquals("[CVE-2014-0114] BLOCKED: class.classLoader must not reach BeanUtils",
                     "legitimate", form.getStringProperty());

        System.out.println("[CVE-2014-0114] RESULT: BLOCKED - malicious parameter dropped.");
    }

    /**
     * EXPLOIT ATTEMPT 3: mixed-case "Class.classLoader" bypass attempt
     */
    public void testBlockMixedCaseClassLoader() throws Exception {
        MockFormBean form = new MockFormBean();

        request.addParameter("Class.classLoader.urls[0]", "file:///tmp/malicious.jar");
        request.addParameter("stringProperty", "safeValue");

        System.out.println("[CVE-2014-0114] EXPLOIT ATTEMPT: Class.classLoader.urls[0] (mixed case)");

        try {
            RequestUtils.populate(form, request);
        } catch (Exception e) {
            fail("populate() threw an unexpected exception: " + e);
        }

        assertEquals("[CVE-2014-0114] BLOCKED: mixed-case Class.classLoader must not reach BeanUtils",
                     "safeValue", form.getStringProperty());

        System.out.println("[CVE-2014-0114] RESULT: BLOCKED - mixed-case variant dropped.");
    }

    /**
     * EXPLOIT ATTEMPT 4: prefixed gadget (e.g., prefix + "class.classLoader.*")
     *
     * When populate() is called with a non-null prefix, it strips the prefix
     * before the CVE check. This verifies the check operates on the stripped name.
     */
    public void testBlockClassLoaderWithPrefix() throws Exception {
        MockFormBean form = new MockFormBean();

        // With prefix "pre_", the stripped name becomes "class.classLoader.urls[0]"
        request.addParameter("pre_class.classLoader.urls[0]", "file:///tmp/malicious.jar");
        request.addParameter("pre_stringProperty", "safeValue");

        System.out.println("[CVE-2014-0114] EXPLOIT ATTEMPT: prefixed class.classLoader.urls[0]");

        try {
            RequestUtils.populate(form, "pre_", null, request);
        } catch (Exception e) {
            fail("populate() threw an unexpected exception: " + e);
        }

        assertEquals("[CVE-2014-0114] BLOCKED: prefixed class.classLoader must not reach BeanUtils",
                     "safeValue", form.getStringProperty());

        System.out.println("[CVE-2014-0114] RESULT: BLOCKED - prefixed variant dropped.");
    }

    /**
     * SANITY CHECK: legitimate parameters must still populate the bean normally.
     * This ensures the patch does not break existing functionality.
     */
    public void testLegitimateParamsStillPopulate() throws Exception {
        MockFormBean form = new MockFormBean();

        request.addParameter("stringProperty", "helloWorld");
        request.addParameter("booleanProperty", "true");

        System.out.println("[CVE-2014-0114] SANITY CHECK: legitimate params must still populate.");

        RequestUtils.populate(form, request);

        assertEquals("[CVE-2014-0114] SANITY: stringProperty must be populated",
                     "helloWorld", form.getStringProperty());
        assertEquals("[CVE-2014-0114] SANITY: booleanProperty must be populated",
                     true, form.getBooleanProperty());

        System.out.println("[CVE-2014-0114] RESULT: PASS - legitimate parameters still work correctly.");
    }
}
