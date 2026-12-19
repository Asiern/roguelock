/**
 * @name Secret or key material written to logs
 * @description A log call (android.util.Log, System.out/err, java.util.logging) includes a secret, key or IV, or prints a stack trace.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.5
 * @precision medium
 * @id mastg/android/sensitive-logging
 * @tags security
 *       external/cwe/cwe-532
 *       mastg/MASTG-TEST-0203
 */

import java
import MastgCommon

predicate isLogCall(MethodCall mc) {
  callsMethod(mc, "android.util", "Log", ["v", "d", "i", "w", "e", "wtf", "println"])
  or
  callsMethod(mc, "java.io", "PrintStream", ["println", "print", "printf", "format"])
  or
  callsMethod(mc, "java.util.logging", "Logger", ["severe", "warning", "info", "config", "fine", "finer", "finest", "log"])
}

module LogConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n.asExpr() instanceof SecretExpr or isCryptoMaterialName(accessedName(n.asExpr()))
  }

  predicate isSink(DataFlow::Node n) { exists(MethodCall mc | isLogCall(mc) and n.asExpr() = mc.getAnArgument()) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module LogFlow = TaintTracking::Global<LogConfig>;

from MethodCall mc, string msg
where
  isAppSource(mc.getFile()) and
  (
    isLogCall(mc) and LogFlow::flowToExpr(mc.getAnArgument()) and msg = "Sensitive value is written to the log."
    or
    callsMethod(mc, "java.lang", "Throwable", "printStackTrace") and msg = "Stack trace is printed to the log."
  )
select mc, msg
