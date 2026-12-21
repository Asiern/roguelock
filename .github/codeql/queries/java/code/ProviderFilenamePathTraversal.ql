/**
 * @name Provider-supplied filename used as a path
 * @description A file name read from a ContentProvider (DISPLAY_NAME) is used to build a File without stripping path components.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id mastg/android/provider-filename-path-traversal
 * @tags security
 *       external/cwe/cwe-22
 *       mastg/MASTG-TEST-0375
 */

import java
import MastgCommon

predicate isFileSink(Expr e) {
  exists(ClassInstanceExpr c | c.getConstructedType().hasQualifiedName("java.io", "File") |
    e = c.getArgument(c.getNumArgument() - 1)
  )
  or
  exists(MethodCall mc | e = receiverOf(mc) |
    calledName(mc) = ["outputStream", "writeText", "writeBytes", "bufferedWriter", "writer"] and
    e.getType().(RefType).hasQualifiedName("java.io", "File")
  )
  or
  exists(ClassInstanceExpr c | e = c.getArgument(0) |
    c.getConstructedType().hasQualifiedName("java.io", ["FileOutputStream", "FileWriter"])
  )
}

module FilenameConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(MethodCall get | get = n.asExpr() |
      callsMethod(get, "android.database", "Cursor", "getString") and
      exists(StringLiteral col | col.getParent+() = get and col.getValue() = "_display_name")
      or
      callsMethod(get, "android.net", "Uri", "getLastPathSegment")
    )
  }

  predicate isSink(DataFlow::Node n) { isFileSink(n.asExpr()) }

  predicate isBarrier(DataFlow::Node n) {
    exists(MethodCall mc | n.asExpr() = mc | calledName(mc) = ["getName", "getCanonicalPath", "substringAfterLast"])
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module FilenameFlow = TaintTracking::Global<FilenameConfig>;

from DataFlow::Node sink
where FilenameFlow::flowTo(sink) and isAppSource(sink.asExpr().getFile())
select sink, "Untrusted provider filename reaches a file path."
