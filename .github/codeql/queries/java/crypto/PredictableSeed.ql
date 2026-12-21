/**
 * @name Random generator seeded with a constant
 * @description Random or SecureRandom receives a hardcoded seed, making its output reproducible.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/predictable-seed
 * @tags security
 *       external/cwe/cwe-336
 *       mastg/MASTG-TEST-0205
 */

import java
import MastgCommon

predicate seedSink(Expr e, Call c) {
  e = c.getArgument(0) and
  (
    c.(ClassInstanceExpr).getConstructedType().getASourceSupertype*().hasQualifiedName("java.util", "Random") and
    c.getNumArgument() = 1
    or
    callsMethod(c, "java.util", "Random", "setSeed")
    or
    callsMethod(c, "java.security", "SecureRandom", "setSeed")
  )
}

module SeedConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n.asExpr() instanceof Literal and
    not n.asExpr() instanceof NullLiteral and
    not n.asExpr() instanceof BooleanLiteral
  }

  predicate isSink(DataFlow::Node n) { seedSink(n.asExpr(), _) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module SeedFlow = TaintTracking::Global<SeedConfig>;

from DataFlow::Node sink, Call c
where SeedFlow::flow(_, sink) and seedSink(sink.asExpr(), c) and isAppSource(c.getFile())
select c, "Random number generator is seeded with a constant value."
