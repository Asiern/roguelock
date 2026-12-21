/**
 * @name Exported component handles untrusted input or exposes data
 * @description A component exported without a permission reads intent extras, displays sensitive data, or answers provider queries with raw database rows.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id mastg/android/exported-component-exposure
 * @tags security
 *       external/cwe/cwe-926
 *       mastg/MASTG-TEST-0365
 */

import java
import MastgCommon

from MethodCall mc, string msg, UnprotectedComponentClass comp
where
  mc.getEnclosingCallable().getDeclaringType() = comp and
  isAppSource(mc.getFile()) and
  (
    comp.getKind() = ["service", "receiver"] and
    callsMethod(mc, "android.content", "Intent", calledName(mc)) and
    calledName(mc).regexpMatch("get.*Extra|getExtras|getData") and
    msg = "Exported " + comp.getName() + " acts on intent data from any app."
    or
    comp.getKind() = ["activity", "activity-alias"] and
    callsMethod(mc, "android.widget", "TextView", "setText") and
    mc.getArgument(0).getAChildExpr*() instanceof SensitiveDataExpr and
    msg = "Exported activity " + comp.getName() + " displays sensitive data to any caller."
    or
    comp.getKind() = "provider" and
    mc.getEnclosingCallable().hasName("query") and
    callsMethod(mc, "android.database.sqlite", "SQLiteDatabase", ["query", "rawQuery"]) and
    msg = "Exported provider " + comp.getName() + " returns database rows to any app."
  )
select mc, msg
