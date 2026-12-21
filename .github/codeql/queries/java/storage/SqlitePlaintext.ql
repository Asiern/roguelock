/**
 * @name Sensitive data stored in plaintext SQLite
 * @description A secret or personal value is inserted into an unencrypted SQLiteDatabase.
 * @kind problem
 * @problem.severity error
 * @security-severity 6.5
 * @precision medium
 * @id mastg/android/sqlite-plaintext
 * @tags security
 *       external/cwe/cwe-312
 *       mastg/MASTG-TEST-0304
 */

import java
import MastgCommon

/** A ContentValues.put of a sensitive key or value, attached to `values` directly or inside `values.apply {}`. */
predicate sensitivePut(Expr values) {
  exists(MethodCall put |
    callsMethod(put, "android.content", "ContentValues", "put") and
    (
      exists(string key | key = put.getArgument(0).(StringLiteral).getValue() | isSecretName(key) or isPiiName(key))
      or
      put.getArgument(1).getAChildExpr*() instanceof SensitiveDataExpr
    )
  |
    DataFlow::localExprFlow(values, receiverOf(put))
    or
    exists(VarAccess v, Variable var |
      v = receiverOf(put) and var = v.getVariable() and DataFlow::localExprFlow(var.getAnAccess(), values)
    )
    or
    exists(MethodCall apply, LambdaExpr le |
      apply.getMethod().hasName("apply") and le = apply.getAnArgument() and
      put.getEnclosingCallable() = le.asMethod() and
      DataFlow::localExprFlow(apply, values)
    )
  )
}

from MethodCall mc
where
  callsMethod(mc, "android.database.sqlite", "SQLiteDatabase",
    ["insert", "insertOrThrow", "insertWithOnConflict", "replace", "replaceOrThrow", "update", "updateWithOnConflict", "execSQL"]) and
  (
    sensitivePut(mc.getAnArgument())
    or
    mc.getMethod().hasName("execSQL") and mc.getArgument(1).getAChildExpr*() instanceof SensitiveDataExpr
  ) and
  isAppSource(mc.getFile())
select mc, "Sensitive value is stored in an unencrypted SQLite database."
