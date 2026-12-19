/**
 * @name Emulator detection check
 * @description Inventory of Build property comparisons used to detect emulators.
 * @kind problem
 * @problem.severity recommendation
 * @security-severity 2.0
 * @precision low
 * @id mastg/android/emulator-detection
 * @tags security
 *       external/cwe/cwe-693
 *       mastg/MASTG-TEST-0351
 */

import java
import MastgCommon

from MethodCall cmp, FieldAccess prop
where
  prop.getField().getDeclaringType().hasQualifiedName("android.os", "Build") and
  prop.getField().getName() = ["FINGERPRINT", "MODEL", "MANUFACTURER", "BRAND", "DEVICE", "PRODUCT", "HARDWARE", "BOARD", "HOST"] and
  receiverOf(cmp).getAChildExpr*() = prop and
  calledName(cmp) = ["contains", "equals", "startsWith", "endsWith"] and
  cmp.getAnArgument().(StringLiteral).getValue().regexpMatch("(?i).*(generic|emulator|sdk|goldfish|ranchu|genymotion|vbox|unknown).*") and
  isAppSource(cmp.getFile())
select cmp, "Emulator detection check on Build." + prop.getField().getName() + "."
