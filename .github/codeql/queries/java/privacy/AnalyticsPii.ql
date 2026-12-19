/**
 * @name Personal data sent to analytics
 * @description A Firebase Analytics event, user property or user id carries personal or secret data.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision medium
 * @id mastg/android/analytics-pii
 * @tags security
 *       external/cwe/cwe-359
 *       mastg/MASTG-TEST-0319
 */

import java
import MastgCommon

/** Holds if `bundle` receives a put of a personal or secret key/value, directly or in `Bundle().apply {}`. */
predicate carriesSensitiveData(Expr bundle) {
  exists(MethodCall put |
    calledName(put).matches("put%") and
    put.getMethod().getDeclaringType().hasQualifiedName("android.os", ["Bundle", "BaseBundle"]) and
    (
      exists(string key | key = put.getArgument(0).(StringLiteral).getValue() | isPiiName(key) or isSecretName(key))
      or
      put.getArgument(1).getAChildExpr*() instanceof SensitiveDataExpr
    )
  |
    exists(MethodCall apply, LambdaExpr le |
      calledName(apply) = "apply" and
      le = apply.getAnArgument() and
      put.getEnclosingCallable() = le.asMethod() and
      DataFlow::localExprFlow(apply, bundle)
    )
    or
    exists(Variable v | receiverOf(put) = v.getAnAccess() and DataFlow::localExprFlow(v.getAnAccess(), bundle))
  )
}

from MethodCall mc
where
  mc.getMethod().getDeclaringType().getQualifiedName().matches("com.google.firebase.analytics.%") and
  calledName(mc) = ["logEvent", "setUserProperty", "setUserId", "setDefaultEventParameters"] and
  (
    carriesSensitiveData(mc.getAnArgument())
    or
    mc.getAnArgument().getAChildExpr*() instanceof SensitiveDataExpr
  ) and
  isAppSource(mc.getFile())
select mc, "Personal or secret data is sent to analytics."
