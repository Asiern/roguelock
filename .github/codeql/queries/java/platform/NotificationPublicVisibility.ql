/**
 * @name Notification visible on the lock screen
 * @description A notification is built with VISIBILITY_PUBLIC, so its full content shows on a locked device.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/notification-public-visibility
 * @tags security
 *       external/cwe/cwe-200
 *       mastg/MASTG-TEST-0315
 */

import java
import MastgCommon

from MethodCall mc
where
  calledName(mc) = "setVisibility" and
  mc.getMethod().getDeclaringType().getQualifiedName().matches(["android.app.Notification$Builder", "androidx.core.app.NotificationCompat$Builder"]) and
  intValue(mc.getArgument(0)) = 1 and
  isAppSource(mc.getFile())
select mc.getArgument(0), "Notification content is public on the lock screen."
