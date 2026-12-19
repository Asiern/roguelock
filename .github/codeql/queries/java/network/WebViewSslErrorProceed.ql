/**
 * @name WebView ignores TLS errors
 * @description onReceivedSslError calls SslErrorHandler.proceed(), loading pages with invalid certificates.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/webview-ssl-error-proceed
 * @tags security
 *       external/cwe/cwe-295
 *       mastg/MASTG-TEST-0284
 */

import java
import MastgCommon

from MethodCall proceed
where
  callsMethod(proceed, "android.webkit", "SslErrorHandler", "proceed") and
  proceed.getEnclosingCallable().hasName("onReceivedSslError") and
  isAppSource(proceed.getFile())
select proceed, "onReceivedSslError proceeds despite the TLS error."
