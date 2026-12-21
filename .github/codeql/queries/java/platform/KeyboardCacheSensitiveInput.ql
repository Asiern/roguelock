/**
 * @name Sensitive text input cached by the keyboard
 * @description A secret-looking text field uses a plain text input type without password variation or NO_SUGGESTIONS, so the keyboard may learn its contents.
 * @kind problem
 * @problem.severity warning
 * @security-severity 4.5
 * @precision medium
 * @id mastg/android/keyboard-cache-sensitive-input
 * @tags security
 *       external/cwe/cwe-524
 *       mastg/MASTG-TEST-0258
 */

import java
import MastgCommon

predicate isSensitiveWidget(MethodCall setter) {
  isSecretName(accessedName(receiverOf(setter)))
  or
  isSecretName(appliedVariable(setter).getName())
  or
  exists(MethodCall hint |
    calledName(hint) = "setHint" and
    hint.getEnclosingCallable() = setter.getEnclosingCallable() and
    isSecretName(hint.getArgument(0).(StringLiteral).getValue())
  )
}

from MethodCall mc, int type
where
  callsMethod(mc, "android.widget", "TextView", "setInputType") and
  type = intValue(mc.getArgument(0)) and
  // TYPE_CLASS_TEXT without PASSWORD (0x80), VISIBLE_PASSWORD (0x90), WEB_PASSWORD (0xe0) or NO_SUGGESTIONS.
  type.bitAnd(15) = 1 and
  not type.bitAnd(4080) = [128, 144, 224] and
  type.bitAnd(524288) = 0 and
  isSensitiveWidget(mc) and
  isAppSource(mc.getFile())
select mc, "Sensitive input field allows keyboard suggestions and caching."
