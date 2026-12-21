/**
 * @name Hardcoded symmetric key material
 * @description A SecretKeySpec built from a literal byte array or string gives every installation the same key.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/hardcoded-crypto-key
 * @tags security
 *       external/cwe/cwe-321
 *       mastg/MASTG-TEST-0212
 */

import java
import MastgCommon

private predicate isLiteralKeyMaterial(Expr e) {
  e.(StringLiteral).getValue().length() >= 8
  or
  count(e.(ArrayCreationExpr).getInit().getAnInit().(CompileTimeConstantExpr)) >= 8
  or
  e.(MethodCall).getMethod().hasName("byteArrayOf") and
  count(e.(MethodCall).getAnArgument().(CompileTimeConstantExpr)) >= 8
}

module HardcodedKeyConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { isLiteralKeyMaterial(n.asExpr()) }

  predicate isSink(DataFlow::Node n) {
    exists(ClassInstanceExpr c |
      c.getConstructedType().hasQualifiedName("javax.crypto.spec", "SecretKeySpec") and
      n.asExpr() = c.getArgument(0)
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module HardcodedKeyFlow = TaintTracking::Global<HardcodedKeyConfig>;

from DataFlow::Node src, DataFlow::Node sink, ClassInstanceExpr spec
where
  HardcodedKeyFlow::flow(src, sink) and
  sink.asExpr() = spec.getArgument(0) and
  isAppSource(spec.getFile())
select spec, "SecretKeySpec is built from hardcoded key material ($@).", src, "literal"
