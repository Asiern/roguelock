/**
 * @name Legacy external storage requested
 * @description android:requestLegacyExternalStorage="true" opts out of scoped storage.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/manifest-legacy-external-storage
 * @tags security
 *       external/cwe/cwe-922
 *       mastg/MASTG-TEST-0202
 */

import java
import MastgCommon

from XmlAttribute a
where
  a = androidAttr(_, "requestLegacyExternalStorage") and
  a.getValue() = "true" and
  isAppXml(a.getElement().getFile())
select a, "The app opts out of scoped storage."
