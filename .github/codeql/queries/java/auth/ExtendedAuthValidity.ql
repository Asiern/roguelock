/**
 * @name Keystore key usable without authentication for a time window
 * @description setUserAuthenticationParameters/ValidityDurationSeconds with a positive timeout lets the key be used without a new authentication.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/extended-auth-validity
 * @tags security
 *       external/cwe/cwe-613
 *       mastg/MASTG-TEST-0330
 */

import java
import MastgCommon

from MethodCall mc, int seconds
where
  calledName(mc) = ["setUserAuthenticationParameters", "setUserAuthenticationValidityDurationSeconds"] and
  mc.getMethod().getDeclaringType().getQualifiedName().matches("android.security.keystore.%") and
  seconds = intValue(mc.getArgument(0)) and
  seconds > 0 and
  isAppSource(mc.getFile())
select mc.getArgument(0), "Key stays usable for " + seconds + " seconds after authentication."
