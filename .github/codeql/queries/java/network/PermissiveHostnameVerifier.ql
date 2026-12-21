/**
 * @name HostnameVerifier that accepts every host
 * @description A HostnameVerifier.verify implementation always returns true, or such a verifier is installed.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/permissive-hostname-verifier
 * @tags security
 *       external/cwe/cwe-297
 *       mastg/MASTG-TEST-0283
 */

import java
import MastgCommon

class PermissiveVerify extends Method {
  PermissiveVerify() {
    this.hasName("verify") and
    this.getNumberOfParameters() = 2 and
    this.getDeclaringType().getASourceSupertype+().hasQualifiedName("javax.net.ssl", "HostnameVerifier") and
    forex(ReturnStmt r | r.getEnclosingCallable() = this |
      r.getExpr().(BooleanLiteral).getBooleanValue() = true
    )
  }
}

from Top t, string msg
where
  exists(PermissiveVerify m, ReturnStmt r | r.getEnclosingCallable() = m and t = r) and
  msg = "HostnameVerifier.verify always returns true."
  or
  exists(MethodCall mc, PermissiveVerify m |
    mc.getMethod().hasName(["setHostnameVerifier", "setDefaultHostnameVerifier", "hostnameVerifier"]) and
    mc.getAnArgument().getType().(RefType).getASourceSupertype*() = m.getDeclaringType() and
    t = mc
  ) and
  msg = "A HostnameVerifier that accepts every host is installed."
select t, msg
