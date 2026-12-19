/**
 * @name Broken cipher algorithm or ECB mode
 * @description Cipher.getInstance receives a transformation that uses a broken algorithm, ECB, or no mode (provider default ECB).
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/weak-cipher-transformation
 * @tags security
 *       external/cwe/cwe-327
 *       mastg/MASTG-TEST-0221
 *       mastg/MASTG-TEST-0232
 */

import java
import MastgCommon

bindingset[t]
string weakness(string t) {
  t.regexpMatch("(?i)(DES|DESede|TripleDES|3DES|RC2|RC4|ARC4|ARCFOUR|Blowfish)(/.*)?") and
  result = "a broken algorithm"
  or
  t.regexpMatch("(?i)(AES|DES|DESede|Blowfish|Camellia|SEED|ARIA)") and
  result = "no explicit mode, so the provider defaults to ECB"
  or
  t.regexpMatch("(?i)[^/]+/ECB/.*") and
  not t.regexpMatch("(?i)(RSA|EC|ECIES)/.*") and
  result = "ECB mode"
}

module TransformationConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { exists(weakness(n.asExpr().(StringLiteral).getValue())) }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall mc |
      callsMethod(mc, "javax.crypto", "Cipher", "getInstance") and n.asExpr() = mc.getArgument(0)
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinValueStep(a, b) }
}

module TransformationFlow = DataFlow::Global<TransformationConfig>;

from DataFlow::Node src, DataFlow::Node sink, MethodCall getInstance, string t
where
  TransformationFlow::flow(src, sink) and
  sink.asExpr() = getInstance.getArgument(0) and
  t = src.asExpr().(StringLiteral).getValue() and
  isAppSource(getInstance.getFile())
select getInstance, "Cipher transformation \"" + t + "\" uses " + weakness(t) + "."
