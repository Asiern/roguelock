/**
 * @name Sensitive data written to external storage
 * @description Secrets or personal data are written to shared or app-specific external storage, which other apps or USB access can read.
 * @kind problem
 * @problem.severity error
 * @security-severity 6.5
 * @precision medium
 * @id mastg/android/external-storage-sensitive-write
 * @tags security
 *       external/cwe/cwe-922
 *       mastg/MASTG-TEST-0202
 */

import java
import MastgCommon

/** A write call and the expression holding the data written. */
predicate writeCall(MethodCall mc, Expr data) {
  calledName(mc) =
    ["write", "writeText", "writeBytes", "appendText", "appendBytes", "print", "println", "append"] and
  data = mc.getAnArgument() and
  not data = receiverOf(mc)
}

predicate isExternalLocation(Expr e) {
  callsMethod(e, "android.os", "Environment", ["getExternalStorageDirectory", "getExternalStoragePublicDirectory"])
  or
  callsMethod(e, "android.content", "Context",
    ["getExternalFilesDir", "getExternalFilesDirs", "getExternalCacheDir", "getExternalCacheDirs", "getExternalMediaDirs"])
  or
  // MediaStore entries live in shared storage.
  callsMethod(e, "android.content", "ContentResolver", "openOutputStream") and
  exists(Expr ref | ref.getEnclosingCallable() = e.getEnclosingCallable() |
    ref.(FieldAccess).getField().getDeclaringType().getQualifiedName().matches("android.provider.MediaStore%") or
    ref.(MethodCall).getMethod().getDeclaringType().getQualifiedName().matches("android.provider.MediaStore%")
  )
}

module DestinationConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { isExternalLocation(n.asExpr()) }

  predicate isSink(DataFlow::Node n) { exists(MethodCall mc | writeCall(mc, _) and n.asExpr() = receiverOf(mc)) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    kotlinValueStep(a, b)
    or
    // File(dir, name), FileOutputStream(file), writer/stream wrappers.
    exists(ClassInstanceExpr c | b.asExpr() = c and a.asExpr() = c.getAnArgument() |
      c.getConstructedType().getASourceSupertype*().hasQualifiedName("java.io", ["File", "OutputStream", "Writer"])
    )
    or
    exists(MethodCall mc | b.asExpr() = mc and a.asExpr() = receiverOf(mc) |
      calledName(mc) =
        ["bufferedWriter", "writer", "outputStream", "printWriter", "buffered", "bufferedOutputStream"]
    )
  }
}

module DestinationFlow = TaintTracking::Global<DestinationConfig>;

module DataConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof SensitiveDataExpr }

  predicate isSink(DataFlow::Node n) { writeCall(_, n.asExpr()) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module DataFlowToWrite = TaintTracking::Global<DataConfig>;

from MethodCall write, Expr data
where
  writeCall(write, data) and
  DestinationFlow::flowToExpr(receiverOf(write)) and
  DataFlowToWrite::flowToExpr(data) and
  isAppSource(write.getFile())
select write, "Sensitive data is written to external storage."
