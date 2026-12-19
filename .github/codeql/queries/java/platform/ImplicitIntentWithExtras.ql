/**
 * @name Implicit intent carries extras
 * @description An intent with extras is sent without a target component or package, so any app with a matching filter can receive it.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.0
 * @precision medium
 * @id mastg/android/implicit-intent-with-extras
 * @tags security
 *       external/cwe/cwe-927
 *       mastg/MASTG-TEST-0372
 */

import java
import MastgCommon

predicate launchArg(Expr e) {
  exists(MethodCall mc | e = mc.getArgument(0) |
    callsMethod(mc, "android.content", "Context",
      ["startActivity", "startActivityForResult", "sendBroadcast", "sendOrderedBroadcast", "startService", "bindService"])
    or
    callsMethod(mc, "android.app", "Activity", ["startActivity", "startActivityForResult"])
  )
}

predicate addsExtras(Expr e) {
  exists(MethodCall mc | e = receiverOf(mc) | callsMethod(mc, "android.content", "Intent", ["putExtra", "putExtras"]))
  or
  exists(MethodCall apply, LambdaExpr le, MethodCall inner |
    calledName(apply) = "apply" and
    e = receiverOf(apply) and
    le = apply.getAnArgument() and
    inner.getEnclosingCallable() = le.asMethod() and
    callsMethod(inner, "android.content", "Intent", ["putExtra", "putExtras"])
  )
}

module IntentConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof ImplicitIntentCreation }

  predicate isSink(DataFlow::Node n) { launchArg(n.asExpr()) or addsExtras(n.asExpr()) or makesIntentExplicit(n.asExpr()) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { intentStep(a, b) }
}

module IntentFlow = DataFlow::Global<IntentConfig>;

predicate reaches(ImplicitIntentCreation c, Expr e) { IntentFlow::flow(DataFlow::exprNode(c), DataFlow::exprNode(e)) }

from ImplicitIntentCreation c, Expr launch, MethodCall send
where
  reaches(c, launch) and
  launchArg(launch) and
  launch = send.getArgument(0) and
  exists(Expr extras | reaches(c, extras) and addsExtras(extras)) and
  not exists(Expr explicit | reaches(c, explicit) and makesIntentExplicit(explicit)) and
  isAppSource(send.getFile())
select send, "Implicit intent with extras is sent; any app can intercept it."
