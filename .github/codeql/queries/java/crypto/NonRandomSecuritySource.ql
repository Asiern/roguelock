/**
 * @name Time-based value used as a security value
 * @description Clock readings (currentTimeMillis, nanoTime, Date, Calendar) are predictable and are used as nonces, tokens or IVs.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id mastg/android/non-random-source
 * @tags security
 *       external/cwe/cwe-330
 *       mastg/MASTG-TEST-0205
 */

import java
import MastgCommon

class ClockRead extends MethodCall {
  ClockRead() {
    callsMethod(this, "java.lang", "System", ["currentTimeMillis", "nanoTime"])
    or
    callsMethod(this, "java.util", "Date", "getTime")
    or
    callsMethod(this, "java.util", "Calendar", ["get", "getTimeInMillis"])
    or
    callsMethod(this, "android.os", "SystemClock", ["elapsedRealtime", "uptimeMillis", "elapsedRealtimeNanos"])
  }
}

predicate securitySink(Expr e) {
  exists(LocalVariableDeclExpr d | isSecurityValueName(d.getVariable().getName()) and e = d.getInit())
  or
  exists(AssignExpr a | isSecurityValueName(a.getDest().(VarAccess).getVariable().getName()) and e = a.getRhs())
  or
  exists(MethodCall c | isSecurityValueName(c.getMethod().getName()) and e = c.getAnArgument())
}

module ClockConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof ClockRead }

  predicate isSink(DataFlow::Node n) { securitySink(n.asExpr()) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module ClockFlow = TaintTracking::Global<ClockConfig>;

from DataFlow::Node src
where ClockFlow::flow(src, _) and isAppSource(src.asExpr().getFile())
select src, "Predictable clock value is used as a security-sensitive value."
