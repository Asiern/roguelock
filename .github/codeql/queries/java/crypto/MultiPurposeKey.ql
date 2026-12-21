/**
 * @name Keystore key pair used for both encryption and signing
 * @description KeyGenParameterSpec purposes combine ENCRYPT/DECRYPT with SIGN/VERIFY.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/multi-purpose-key
 * @tags security
 *       external/cwe/cwe-323
 *       mastg/MASTG-TEST-0307
 */

import java
import MastgCommon

from ClassInstanceExpr c, int purposes
where
  c.getConstructedType().hasQualifiedName("android.security.keystore", "KeyGenParameterSpec$Builder") and
  purposes = intValue(c.getArgument(1)) and
  // PURPOSE_ENCRYPT=1, DECRYPT=2, SIGN=4, VERIFY=8
  purposes.bitAnd(3) != 0 and
  purposes.bitAnd(12) != 0 and
  isAppSource(c.getFile())
select c.getArgument(1), "Key is authorised for both encryption and signing purposes."
