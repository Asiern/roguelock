/**
 * @name ContentProvider returns a path-traversal filename
 * @description A ContentProvider reports a DISPLAY_NAME containing ../, a pattern used to attack apps that trust provider filenames.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.0
 * @precision medium
 * @id mastg/android/provider-traversal-filename
 * @tags security
 *       external/cwe/cwe-22
 *       mastg/MASTG-TEST-0375
 */

import java
import MastgCommon

from StringLiteral l
where
  l.getValue().matches(["%../%", "%..\\\\%"]) and
  // The literal may sit in a lambda inside the provider, so match on the file.
  exists(Class provider |
    provider.getASourceSupertype+().hasQualifiedName("android.content", "ContentProvider") and
    provider.getFile() = l.getFile()
  ) and
  isAppSource(l.getFile())
select l, "Provider returns a filename containing path traversal."
