/**
 * @name Insecure PendingIntent
 * @description A PendingIntent is mutable (FLAG_MUTABLE) or wraps an implicit intent, so a receiving app can redirect it or fill in its contents.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.0
 * @precision medium
 * @id mastg/android/insecure-pending-intent
 * @tags security
 *       external/cwe/cwe-927
 *       mastg/MASTG-TEST-0381
 */

import java
import MastgCommon

predicate pendingIntentCall(MethodCall mc) {
  callsMethod(mc, "android.app", "PendingIntent",
    ["getActivity", "getActivities", "getBroadcast", "getService", "getForegroundService"])
}

module MutableFlagConfig implements DataFlow::ConfigSig {
  // FLAG_MUTABLE = 0x02000000
  predicate isSource(DataFlow::Node n) { n.asExpr().(IntegerLiteral).getIntValue().bitAnd(33554432) != 0 }

  predicate isSink(DataFlow::Node n) { exists(MethodCall mc | pendingIntentCall(mc) and n.asExpr() = mc.getArgument(3)) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module MutableFlagFlow = TaintTracking::Global<MutableFlagConfig>;

module BaseIntentConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof ImplicitIntentCreation }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall mc | pendingIntentCall(mc) and n.asExpr() = mc.getArgument(2)) or
    makesIntentExplicit(n.asExpr())
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { intentStep(a, b) }
}

module BaseIntentFlow = DataFlow::Global<BaseIntentConfig>;

predicate wrapsImplicitIntent(MethodCall mc) {
  exists(ImplicitIntentCreation c |
    BaseIntentFlow::flow(DataFlow::exprNode(c), DataFlow::exprNode(mc.getArgument(2))) and
    not exists(Expr e | BaseIntentFlow::flow(DataFlow::exprNode(c), DataFlow::exprNode(e)) and makesIntentExplicit(e))
  )
}

from MethodCall mc, string msg
where
  pendingIntentCall(mc) and
  isAppSource(mc.getFile()) and
  (
    MutableFlagFlow::flowToExpr(mc.getArgument(3)) and wrapsImplicitIntent(mc) and
    msg = "Mutable PendingIntent wraps an implicit intent."
    or
    MutableFlagFlow::flowToExpr(mc.getArgument(3)) and not wrapsImplicitIntent(mc) and
    msg = "PendingIntent is mutable."
    or
    not MutableFlagFlow::flowToExpr(mc.getArgument(3)) and wrapsImplicitIntent(mc) and
    msg = "PendingIntent wraps an implicit intent."
  )
select mc, msg
