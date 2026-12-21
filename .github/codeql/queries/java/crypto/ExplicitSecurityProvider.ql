/**
 * @name Explicit JCA security provider
 * @description A JCA getInstance call pins a provider (e.g. "BC") instead of using the platform default; Android deprecated these providers.
 * @kind problem
 * @problem.severity warning
 * @security-severity 4.0
 * @precision medium
 * @id mastg/android/explicit-security-provider
 * @tags security
 *       external/cwe/cwe-477
 *       mastg/MASTG-TEST-0312
 */

import java
import MastgCommon

from MethodCall mc
where
  mc.getMethod().hasName("getInstance") and
  mc.getNumArgument() = 2 and
  mc.getMethod()
      .getDeclaringType()
      .hasQualifiedName(["javax.crypto", "java.security"],
        [
          "Cipher", "KeyGenerator", "Mac", "SecretKeyFactory", "KeyAgreement", "MessageDigest",
          "Signature", "KeyPairGenerator", "KeyFactory", "SecureRandom", "AlgorithmParameters"
        ]) and
  not exists(StringLiteral l |
    DataFlow::localExprFlow(l, mc.getArgument(1)) and
    l.getValue().matches(["AndroidKeyStore%", "AndroidOpenSSL"])
  ) and
  isAppSource(mc.getFile())
select mc, "Cryptographic API pinned to an explicit security provider."
