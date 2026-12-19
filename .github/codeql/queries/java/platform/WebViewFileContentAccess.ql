/**
 * @name WebView allows file or content access
 * @description WebSettings enables file access, file-URL cross-origin access, universal access from file URLs, or content:// access.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.0
 * @precision high
 * @id mastg/android/webview-file-content-access
 * @tags security
 *       external/cwe/cwe-200
 *       mastg/MASTG-TEST-0250
 */

import java
import MastgCommon

from MethodCall mc
where
  callsMethod(mc, "android.webkit", "WebSettings",
    ["setAllowFileAccess", "setAllowFileAccessFromFileURLs", "setAllowUniversalAccessFromFileURLs", "setAllowContentAccess"]) and
  mc.getArgument(0).(BooleanLiteral).getBooleanValue() = true and
  isAppSource(mc.getFile())
select mc, "WebView setting " + calledName(mc).suffix(3) + " is enabled."
