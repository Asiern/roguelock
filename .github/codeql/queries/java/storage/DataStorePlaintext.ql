/**
 * @name Sensitive data stored in plaintext DataStore
 * @description A secret or personal value is written to a Preferences DataStore, which is not encrypted.
 * @kind problem
 * @problem.severity error
 * @security-severity 6.5
 * @precision high
 * @id mastg/android/datastore-plaintext
 * @tags security
 *       external/cwe/cwe-312
 *       mastg/MASTG-TEST-0305
 */

import java
import MastgCommon

from MethodCall set
where
  set.getMethod().hasName("set") and
  set.getMethod().getDeclaringType().getASourceSupertype*().hasQualifiedName("androidx.datastore.preferences.core", "MutablePreferences") and
  set.getArgument(1).getAChildExpr*() instanceof SensitiveDataExpr and
  isAppSource(set.getFile())
select set, "Sensitive value is stored unencrypted in DataStore."
