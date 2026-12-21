/**
 * @name Instrumentation (Frida) detection or self-termination
 * @description Inventory of Frida artefact checks (/proc/self/maps, frida strings, default port) and Process.killProcess reactions.
 * @kind problem
 * @problem.severity recommendation
 * @security-severity 2.0
 * @precision low
 * @id mastg/android/frida-detection
 * @tags security
 *       external/cwe/cwe-693
 *       mastg/MASTG-TEST-0341
 */

import java
import MastgCommon

/** Holds if `e` is compared against or opened, rather than displayed. */
predicate isProbeArgument(Expr e) {
  exists(Call c | e = c.getAnArgument() |
    c.getCallee().getName().regexpMatch("(contains|equals|startsWith|endsWith|indexOf|matches|readText|readLines|forEachLine|useLines)(\\$default)?") or
    c.(ClassInstanceExpr).getConstructedType().hasQualifiedName("java.io", ["File", "FileReader", "FileInputStream"]) or
    c.(ClassInstanceExpr).getConstructedType().hasQualifiedName("java.net", ["Socket", "InetSocketAddress"])
  )
}

from Expr e
where
  (
    e.(StringLiteral).getValue().regexpMatch("(?i).*(frida|gum-js-loop|gmain|linjector|/proc/self/maps|/proc/self/task).*") and
    isProbeArgument(e)
    or
    e.(IntegerLiteral).getIntValue() = 27042 and isProbeArgument(e)
    or
    callsMethod(e, "android.os", "Process", "killProcess")
  ) and
  isAppSource(e.getFile())
select e, "Instrumentation detection or tamper reaction."
