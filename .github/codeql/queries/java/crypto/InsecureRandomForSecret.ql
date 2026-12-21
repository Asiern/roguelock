/**
 * @name Non-cryptographic random value used for a secret
 * @description A value from java.util.Random, Math.random, kotlin.random or ThreadLocalRandom ends up in a token, password or code.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/insecure-random-secret
 * @tags security
 *       external/cwe/cwe-330
 *       mastg/MASTG-TEST-0204
 */

import java
import MastgCommon

class InsecureRandomCall extends MethodCall {
  InsecureRandomCall() {
    exists(RefType t | t = this.getMethod().getDeclaringType() |
      t.getASourceSupertype*().hasQualifiedName("java.util", "Random") and
      this.getMethod().getName().regexpMatch("next.*|ints|longs|doubles") and
      not this.getQualifier().getType().(RefType).getASourceSupertype*().hasQualifiedName("java.security", "SecureRandom")
      or
      t.hasQualifiedName("java.lang", ["Math", "StrictMath"]) and this.getMethod().hasName("random")
      or
      t.getPackage().getName() = "kotlin.random" and this.getMethod().getName().regexpMatch("next.*")
    )
  }
}

/** A destination whose name marks it as security-relevant. */
predicate securitySink(Expr e) {
  exists(LocalVariableDeclExpr d | isSecurityValueName(d.getVariable().getName()) and e = d.getInit())
  or
  exists(AssignExpr a | isSecurityValueName(a.getDest().(VarAccess).getVariable().getName()) and e = a.getRhs())
  or
  exists(MethodCall mc | isSecurityValueName(accessedName(receiverOf(mc))) and e = mc.getAnArgument())
  or
  exists(ReturnStmt r | isSecurityValueName(r.getEnclosingCallable().getName()) and e = r.getExpr())
  or
  exists(Call c, int i |
    isSecurityValueName(c.getCallee().getParameter(i).getName()) and e = c.getArgument(i)
  )
}

module RandomConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof InsecureRandomCall }

  predicate isSink(DataFlow::Node n) { securitySink(n.asExpr()) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module RandomFlow = TaintTracking::Global<RandomConfig>;

from DataFlow::Node src
where RandomFlow::flow(src, _) and isAppSource(src.asExpr().getFile())
select src, "Non-cryptographic random value is used for a security-sensitive value."
