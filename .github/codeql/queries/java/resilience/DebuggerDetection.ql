/**
 * @name Debugger detection check
 * @description Inventory of JDWP/debugger checks (Debug.isDebuggerConnected, waitingForDebugger, TracerPid).
 * @kind problem
 * @problem.severity recommendation
 * @security-severity 2.0
 * @precision low
 * @id mastg/android/debugger-detection
 * @tags security
 *       external/cwe/cwe-693
 *       mastg/MASTG-TEST-0352
 */

import java
import MastgCommon

from Expr e
where
  (
    callsMethod(e, "android.os", "Debug", ["isDebuggerConnected", "waitingForDebugger"])
    or
    e.(StringLiteral).getValue().matches("%TracerPid%") and
    exists(MethodCall cmp | e = cmp.getAnArgument() |
      calledName(cmp) = ["contains", "startsWith", "equals", "indexOf", "matches"]
    )
  ) and
  isAppSource(e.getFile())
select e, "Debugger detection check."
