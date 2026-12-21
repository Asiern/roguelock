/**
 * @name Root detection check
 * @description Inventory of Java/Kotlin root checks (su binaries, root-management packages, test-keys); these are easy to hook or rename.
 * @kind problem
 * @problem.severity recommendation
 * @security-severity 2.0
 * @precision low
 * @id mastg/android/root-detection
 * @tags security
 *       external/cwe/cwe-919
 *       mastg/MASTG-TEST-0324
 */

import java
import MastgCommon

bindingset[s]
predicate isRootIndicator(string s) {
  s.regexpMatch("(?i).*(/su|/busybox|superuser|magisk|supersu|kingroot|test-keys|daemonsu).*")
}

module RootPathConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { isRootIndicator(n.asExpr().(StringLiteral).getValue()) }

  predicate isSink(DataFlow::Node n) {
    exists(ClassInstanceExpr c | c.getConstructedType().hasQualifiedName("java.io", "File") and n.asExpr() = c.getAnArgument())
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinValueStep(a, b) }
}

module RootPathFlow = DataFlow::Global<RootPathConfig>;

from Expr e
where
  isAppSource(e.getFile()) and
  (
    // File(<root path>).exists()
    exists(ClassInstanceExpr file, DataFlow::Node sink |
      RootPathFlow::flowTo(sink) and
      sink.asExpr() = file.getAnArgument() and
      callsMethod(e, "java.io", "File", ["exists", "canRead", "canExecute", "isFile"]) and
      DataFlow::localExprFlow(file, receiverOf(e))
    )
    or
    // Build.TAGS?.contains("test-keys") and similar string comparisons.
    exists(MethodCall cmp | cmp = e |
      calledName(cmp) = ["contains", "equals", "startsWith", "endsWith"] and
      isRootIndicator(cmp.getAnArgument().(StringLiteral).getValue())
    )
  )
select e, "Root detection check."
