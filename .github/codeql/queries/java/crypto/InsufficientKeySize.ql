/**
 * @name Insufficient cryptographic key size
 * @description An asymmetric key smaller than 2048 bits or a symmetric key smaller than 128 bits is generated.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/insufficient-key-size
 * @tags security
 *       external/cwe/cwe-326
 *       mastg/MASTG-TEST-0208
 */

import java
import MastgCommon

predicate asymmetricSizeSink(Expr e) {
  exists(MethodCall mc | e = mc.getArgument(0) |
    callsMethod(mc, "java.security", "KeyPairGenerator", "initialize") and
    mc.getArgument(0).getType().hasName("int")
    or
    mc.getMethod().hasName("setKeySize") and
    mc.getMethod().getDeclaringType().getQualifiedName() = "android.security.keystore.KeyGenParameterSpec$Builder"
  )
  or
  exists(ClassInstanceExpr c | e = c.getArgument(0) |
    c.getConstructedType()
        .hasQualifiedName("java.security.spec", ["RSAKeyGenParameterSpec", "DSAGenParameterSpec"])
  )
}

predicate symmetricSizeSink(Expr e) {
  exists(MethodCall mc |
    callsMethod(mc, "javax.crypto", "KeyGenerator", "init") and
    mc.getArgument(0).getType().hasName("int") and
    e = mc.getArgument(0)
  )
}

module KeySizeConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof IntegerLiteral }

  predicate isSink(DataFlow::Node n) { asymmetricSizeSink(n.asExpr()) or symmetricSizeSink(n.asExpr()) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinValueStep(a, b) }
}

module KeySizeFlow = DataFlow::Global<KeySizeConfig>;

from DataFlow::Node src, DataFlow::Node sink, int bits
where
  KeySizeFlow::flow(src, sink) and
  bits = src.asExpr().(IntegerLiteral).getIntValue() and
  (
    asymmetricSizeSink(sink.asExpr()) and bits < 2048 and not bits in [224, 256, 384, 521]
    or
    symmetricSizeSink(sink.asExpr()) and bits < 128
  ) and
  isAppSource(sink.asExpr().getFile())
select sink, "Key generated with an insufficient size of " + bits + " bits."
