/**
 * @name Sensitive action without overlay protection
 * @description A click listener triggers a transfer, payment or approval, but the view neither filters obscured touches nor is in a window that hides overlays.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.5
 * @precision medium
 * @id mastg/android/overlay-unprotected-action
 * @tags security
 *       external/cwe/cwe-1021
 *       mastg/MASTG-TEST-0340
 */

import java
import MastgCommon

predicate isProtected(Variable v, RefType activity) {
  exists(MethodCall filter |
    callsMethod(filter, "android.view", "View", ["setFilterTouchesWhenObscured"]) and
    filter.getArgument(0).(BooleanLiteral).getBooleanValue() = true
  |
    receiverOf(filter) = v.getAnAccess() or appliedVariable(filter) = v
  )
  or
  exists(MethodCall touch |
    callsMethod(touch, "android.view", "View", "setOnTouchListener") and receiverOf(touch) = v.getAnAccess()
  )
  or
  exists(MethodCall hide |
    calledName(hide) = "setHideOverlayWindows" and
    hide.getArgument(0).(BooleanLiteral).getBooleanValue() = true and
    hide.getEnclosingCallable().getDeclaringType() = activity
  )
}

from MethodCall click, Variable view, MethodCall action
where
  callsMethod(click, "android.view", "View", "setOnClickListener") and
  receiverOf(click) = view.getAnAccess() and
  action = callInsideListener(click.getArgument(0)) and
  calledName(action).regexpMatch("(?i).*(transfer|payment|purchase|approv|authori[sz]|grant|withdraw).*") and
  not isProtected(view, click.getEnclosingCallable().getDeclaringType()) and
  isAppSource(click.getFile())
select click, "Click handler performs a sensitive action (" + calledName(action) + ") without overlay protection."
