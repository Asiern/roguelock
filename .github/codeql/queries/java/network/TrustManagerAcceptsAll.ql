/**
 * @name X509TrustManager check that never rejects
 * @description checkServerTrusted/checkClientTrusted has an empty body, so every certificate chain is accepted.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/trustmanager-accepts-all
 * @tags security
 *       external/cwe/cwe-295
 *       mastg/MASTG-TEST-0282
 */

import java
import MastgCommon

from Method m
where
  m.hasName(["checkServerTrusted", "checkClientTrusted"]) and
  m.getDeclaringType().getASourceSupertype+().hasQualifiedName("javax.net.ssl", "X509TrustManager") and
  m.getBody().getNumStmt() = 0 and
  isAppSource(m.getFile())
select m, m.getName() + " accepts every certificate chain."
