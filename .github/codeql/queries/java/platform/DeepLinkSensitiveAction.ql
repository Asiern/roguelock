/**
 * @name Deep link parameter drives a sensitive action
 * @description A value from a deep-link URI reaches a transfer, payment or approval method without validation.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.0
 * @precision medium
 * @id mastg/android/deep-link-sensitive-action
 * @tags security
 *       external/cwe/cwe-20
 *       mastg/MASTG-TEST-0394
 */

import java
import MastgCommon

module DeepLinkConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    callsMethod(n.asExpr(), "android.net", "Uri",
      ["getQueryParameter", "getQueryParameters", "getPathSegments", "getLastPathSegment", "getFragment"])
  }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall mc | n.asExpr() = mc.getAnArgument() |
      mc.getMethod().fromSource() and
      calledName(mc).regexpMatch("(?i).*(transfer|payment|purchase|approv|authori[sz]|grant|withdraw).*")
    )
  }

  predicate isBarrier(DataFlow::Node n) {
    // Numeric parsing is a (minimal) validation step.
    exists(MethodCall mc | n.asExpr() = mc | calledName(mc).regexpMatch("to(Long|Int|BigDecimal)(OrNull)?|parse.*"))
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinValueStep(a, b) }
}

module DeepLinkFlow = TaintTracking::Global<DeepLinkConfig>;

from DataFlow::Node sink, MethodCall action
where
  DeepLinkFlow::flowTo(sink) and
  sink.asExpr() = action.getAnArgument() and
  isAppSource(action.getFile())
select action, "Deep link parameter reaches " + calledName(action) + " without validation."
