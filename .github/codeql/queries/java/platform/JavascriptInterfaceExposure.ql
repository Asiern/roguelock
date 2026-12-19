/**
 * @name JavaScript bridge exposes data or actions
 * @description A @JavascriptInterface method returns app data or changes app state, reachable by any script in the WebView.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.0
 * @precision medium
 * @id mastg/android/javascript-interface-exposure
 * @tags security
 *       external/cwe/cwe-749
 *       mastg/MASTG-TEST-0334
 */

import java
import MastgCommon

predicate isBridgeMethod(Method m) { m.getAnAnnotation().getType().hasQualifiedName("android.webkit", "JavascriptInterface") }

from Top t, string msg
where
  isAppSource(t.getFile()) and
  (
    exists(ReturnStmt r | r = t |
      isBridgeMethod(r.getEnclosingCallable()) and
      not r.getExpr() instanceof Literal and
      not r.getExpr().getType().hasName("Unit")
    ) and
    msg = "JavaScript bridge method returns app data to web content."
    or
    exists(MethodCall mc, Method bridge | mc = t |
      isBridgeMethod(bridge) and
      (mc.getEnclosingCallable() = bridge or bridge.calls+(mc.getEnclosingCallable())) and
      (
        calledName(mc).regexpMatch("put.*|remove|clear") and
        mc.getMethod().getDeclaringType().getASourceSupertype*().hasQualifiedName("android.content", "SharedPreferences$Editor")
        or
        calledName(mc).regexpMatch("startActivity|sendBroadcast|startService|exec|delete|writeText|writeBytes")
      )
    ) and
    msg = "JavaScript bridge method lets web content change app state."
  )
select t, msg
