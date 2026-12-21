/**
 * @name Compose dialog disables secure flag
 * @description DialogProperties uses SecureFlagPolicy.SecureOff, so the dialog can be captured even when the window is secure.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/compose-secure-off
 * @tags security
 *       external/cwe/cwe-200
 *       mastg/MASTG-TEST-0293
 */

import java
import MastgCommon

from FieldAccess fa
where
  fa.getField().hasName("SecureOff") and
  fa.getField().getDeclaringType().hasQualifiedName("androidx.compose.ui.window", "SecureFlagPolicy") and
  isAppSource(fa.getFile())
select fa, "Dialog content is excluded from FLAG_SECURE protection."
