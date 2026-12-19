/**
 * @name Android Keystore key allows ECB block mode
 * @description KeyGenParameterSpec/KeyProtection setBlockModes includes ECB.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision high
 * @id mastg/android/keystore-ecb-block-mode
 * @tags security
 *       external/cwe/cwe-327
 *       mastg/MASTG-TEST-0350
 */

import java
import MastgCommon

from MethodCall mc, StringLiteral ecb
where
  mc.getMethod().hasName("setBlockModes") and
  mc.getMethod().getDeclaringType().getQualifiedName().matches("android.security.keystore.%") and
  ecb.getParent+() = mc and
  ecb.getValue() = "ECB" and
  isAppSource(mc.getFile())
select ecb, "Keystore key spec permits the ECB block mode."
