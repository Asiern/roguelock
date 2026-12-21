/**
 * @name App draws an overlay window
 * @description WindowManager.addView places a window above other apps, which can be used for tapjacking.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision medium
 * @id mastg/android/overlay-window
 * @tags security
 *       external/cwe/cwe-1021
 *       mastg/MASTG-TEST-0340
 */

import java
import MastgCommon

from MethodCall mc
where
  calledName(mc) = "addView" and
  receiverOf(mc).getType().(RefType).getASourceSupertype*().hasQualifiedName("android.view", "WindowManager") and
  isAppSource(mc.getFile())
select mc, "A window is drawn over other apps."
