/**
 * @name WebViewClient loads URLs without validation
 * @description shouldOverrideUrlLoading always returns false, or shouldInterceptRequest only delegates to super, so the WebView loads any URL.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.5
 * @precision medium
 * @id mastg/android/webviewclient-no-url-validation
 * @tags security
 *       external/cwe/cwe-939
 *       mastg/MASTG-TEST-0398
 */

import java
import MastgCommon

predicate isWebViewClient(RefType t) { t.getASourceSupertype+().hasQualifiedName("android.webkit", "WebViewClient") }

predicate allowsEveryUrl(Method m) {
  m.hasName("shouldOverrideUrlLoading") and
  isWebViewClient(m.getDeclaringType()) and
  forex(ReturnStmt r | r.getEnclosingCallable() = m | r.getExpr().(BooleanLiteral).getBooleanValue() = false)
}

predicate onlyDelegatesIntercept(Method m) {
  m.hasName("shouldInterceptRequest") and
  isWebViewClient(m.getDeclaringType()) and
  forex(ReturnStmt r | r.getEnclosingCallable() = m | r.getExpr().(MethodCall).getQualifier() instanceof SuperAccess)
}

from Top t, string msg
where
  isAppSource(t.getFile()) and
  (
    exists(Method m | allowsEveryUrl(m) and t.(ReturnStmt).getEnclosingCallable() = m) and
    msg = "shouldOverrideUrlLoading lets the WebView load any URL."
    or
    exists(Method m | onlyDelegatesIntercept(m) and t.(ReturnStmt).getEnclosingCallable() = m) and
    msg = "shouldInterceptRequest does not inspect requests."
    or
    exists(MethodCall set, Method m |
      t = set and
      callsMethod(set, "android.webkit", "WebView", "setWebViewClient") and
      set.getArgument(0).getType() = m.getDeclaringType() and
      (allowsEveryUrl(m) or onlyDelegatesIntercept(m))
    ) and
    msg = "WebViewClient installed here does not validate the URLs it loads."
  )
select t, msg
