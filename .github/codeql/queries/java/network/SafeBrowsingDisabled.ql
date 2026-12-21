/**
 * @name WebView Safe Browsing disabled
 * @description WebSettings.setSafeBrowsingEnabled(false) turns off Google Safe Browsing checks.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/safe-browsing-disabled
 * @tags security
 *       external/cwe/cwe-1188
 *       mastg/MASTG-TEST-0399
 */

import java
import MastgCommon

from MethodCall mc
where
  callsMethod(mc, "android.webkit", "WebSettings", "setSafeBrowsingEnabled") and
  mc.getArgument(0).(BooleanLiteral).getBooleanValue() = false and
  isAppSource(mc.getFile())
select mc, "Safe Browsing is disabled for this WebView."
