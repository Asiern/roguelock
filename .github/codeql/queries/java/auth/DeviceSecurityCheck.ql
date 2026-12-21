/**
 * @name Device security state check
 * @description Uses of KeyguardManager.isDeviceSecure/isKeyguardSecure or BiometricManager.canAuthenticate; review that sensitive features are gated on the result.
 * @kind problem
 * @problem.severity recommendation
 * @security-severity 2.0
 * @precision low
 * @id mastg/android/device-security-check
 * @tags security
 *       external/cwe/cwe-287
 *       mastg/MASTG-TEST-0247
 */

import java
import MastgCommon

from MethodCall mc
where
  (
    callsMethod(mc, "android.app", "KeyguardManager", ["isDeviceSecure", "isKeyguardSecure"])
    or
    calledName(mc) = "canAuthenticate" and
    mc.getMethod().getDeclaringType().hasQualifiedName(["android.hardware.biometrics", "androidx.biometric"], "BiometricManager")
  ) and
  isAppSource(mc.getFile())
select mc, "Device security state is checked with " + calledName(mc) + "."
