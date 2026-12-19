/**
 * @name Biometric prompt falls back to device credential
 * @description BiometricPrompt allows DEVICE_CREDENTIAL (or setDeviceCredentialAllowed(true)), so a PIN or pattern can replace the biometric for sensitive actions.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision medium
 * @id mastg/android/biometric-credential-fallback
 * @tags security
 *       external/cwe/cwe-287
 *       mastg/MASTG-TEST-0326
 */

import java
import MastgCommon

from Expr e, MethodCall mc
where
  isAppSource(mc.getFile()) and
  (
    // Authenticators.DEVICE_CREDENTIAL = 0x8000
    calledName(mc) = "setAllowedAuthenticators" and
    mc.getMethod().getDeclaringType().getName() = "Builder" and
    e = mc.getArgument(0).getAChildExpr*().(IntegerLiteral) and
    e.(IntegerLiteral).getIntValue().bitAnd(32768) != 0
    or
    calledName(mc) = "setDeviceCredentialAllowed" and
    mc.getArgument(0).(BooleanLiteral).getBooleanValue() = true and
    e = mc
  )
select e, "Authentication accepts the device credential instead of requiring a biometric."
