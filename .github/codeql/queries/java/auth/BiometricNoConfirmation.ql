/**
 * @name Biometric prompt without explicit confirmation
 * @description setConfirmationRequired(false) lets passive biometrics (face) authorise an action without the user confirming it.
 * @kind problem
 * @problem.severity warning
 * @security-severity 4.5
 * @precision high
 * @id mastg/android/biometric-no-confirmation
 * @tags security
 *       external/cwe/cwe-862
 *       mastg/MASTG-TEST-0329
 */

import java
import MastgCommon

from MethodCall mc
where
  calledName(mc) = "setConfirmationRequired" and
  mc.getArgument(0).(BooleanLiteral).getBooleanValue() = false and
  isAppSource(mc.getFile())
select mc.getArgument(0), "Biometric prompt does not require explicit user confirmation."
