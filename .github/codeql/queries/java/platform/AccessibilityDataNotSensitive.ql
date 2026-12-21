/**
 * @name Sensitive view not protected from accessibility services
 * @description setAccessibilityDataSensitive(ACCESSIBILITY_DATA_SENSITIVE_NO) lets any accessibility service read and act on the view.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/accessibility-data-not-sensitive
 * @tags security
 *       external/cwe/cwe-200
 *       mastg/MASTG-TEST-0403
 */

import java
import MastgCommon

from MethodCall mc
where
  callsMethod(mc, "android.view", "View", "setAccessibilityDataSensitive") and
  // ACCESSIBILITY_DATA_SENSITIVE_NO = 2
  intValue(mc.getArgument(0)) = 2 and
  isAppSource(mc.getFile())
select mc, "View explicitly opts out of accessibility data protection."
