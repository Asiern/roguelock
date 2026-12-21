/**
 * @name Sensitive data stored in plaintext SharedPreferences
 * @description A secret or personal value is stored with SharedPreferences.Editor outside EncryptedSharedPreferences.
 * @kind problem
 * @problem.severity error
 * @security-severity 6.5
 * @precision high
 * @id mastg/android/shared-prefs-plaintext
 * @tags security
 *       external/cwe/cwe-312
 *       mastg/MASTG-TEST-0287
 */

import java
import MastgCommon

module EncryptedConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    callsMethod(n.asExpr(), "androidx.security.crypto", "EncryptedSharedPreferences", "create")
  }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall edit | edit.getMethod().hasName("edit") and n.asExpr() = receiverOf(edit))
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinValueStep(a, b) }
}

module EncryptedFlow = DataFlow::Global<EncryptedConfig>;

/** The `edit()` call that produced the editor `e`, following chained put calls and locals. */
MethodCall editCallOf(Expr e) {
  result = e and result.getMethod().hasName("edit")
  or
  result = editCallOf(receiverOf(e.(MethodCall))) and e.(MethodCall).getMethod().getName().matches("put%")
  or
  exists(Expr src | DataFlow::localExprFlow(src, e) and src != e and result = editCallOf(src))
}

module SensitiveValueConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof SensitiveDataExpr }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall put | isPrefsPut(put) and n.asExpr() = put.getArgument(1))
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module SensitiveValueFlow = TaintTracking::Global<SensitiveValueConfig>;

predicate isPrefsPut(MethodCall put) {
  put.getMethod().getName().matches("put%") and
  put.getMethod().getDeclaringType().getASourceSupertype*().hasQualifiedName("android.content", "SharedPreferences$Editor")
}

from MethodCall put
where
  isPrefsPut(put) and
  (
    exists(string key | key = put.getArgument(0).(StringLiteral).getValue() |
      isSecretName(key) or isPiiName(key)
    )
    or
    SensitiveValueFlow::flowToExpr(put.getArgument(1))
  ) and
  not EncryptedFlow::flowToExpr(receiverOf(editCallOf(receiverOf(put)))) and
  isAppSource(put.getFile())
select put, "Sensitive value is stored unencrypted in SharedPreferences."
