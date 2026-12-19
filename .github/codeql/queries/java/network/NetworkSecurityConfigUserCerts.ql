/**
 * @name Network security config trusts user-added CAs
 * @description A trust anchor with src="user" outside debug-overrides lets user-installed CAs intercept TLS.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/nsc-user-certificates
 * @tags security
 *       external/cwe/cwe-295
 *       mastg/MASTG-TEST-0286
 */

import java
import MastgCommon

predicate trustsUserCerts(XmlElement certs) {
  isAppXml(certs.getFile()) and
  certs.getName() = "certificates" and
  certs.getAttributeValue("src") = "user" and
  not certs.getParent+().(XmlElement).getName() = "debug-overrides"
}

from XmlLocatable l, string msg
where
  trustsUserCerts(l) and msg = "Trust anchors include user-installed certificates."
  or
  exists(XmlAttribute a, XmlElement certs | a = l |
    a = androidAttr(_, "networkSecurityConfig") and
    isAppXml(a.getElement().getFile()) and
    trustsUserCerts(certs) and
    a.getValue() = "@xml/" + certs.getFile().getStem()
  ) and
  msg = "The network security config referenced here trusts user-installed certificates."
select l, msg
