/**
 * @name Screenshots allowed in Recents
 * @description setRecentsScreenshotEnabled is not passed a constant false, so the Recents preview may show sensitive screens.
 * @kind problem
 * @problem.severity warning
 * @security-severity 4.5
 * @precision medium
 * @id mastg/android/recents-screenshot-enabled
 * @tags security
 *       external/cwe/cwe-200
 *       mastg/MASTG-TEST-0292
 */

import java
import MastgCommon

from MethodCall mc
where
  callsMethod(mc, "android.app", "Activity", "setRecentsScreenshotEnabled") and
  not mc.getArgument(0).(BooleanLiteral).getBooleanValue() = false and
  isAppSource(mc.getFile())
select mc, "Recents screenshots may be enabled for this activity."
