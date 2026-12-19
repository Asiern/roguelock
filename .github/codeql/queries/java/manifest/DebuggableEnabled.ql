/**
 * @name Debuggable flag enabled in the manifest
 * @description android:debuggable="true" allows debuggers to attach to release builds.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.0
 * @precision high
 * @id mastg/android/manifest-debuggable
 * @tags security
 *       external/cwe/cwe-489
 *       mastg/MASTG-TEST-0226
 */

import java
import MastgCommon

from XmlAttribute a
where
  a = androidAttr(_, "debuggable") and
  a.getElement().getName() = "application" and
  a.getValue() = "true" and
  isAppXml(a.getElement().getFile())
select a, "The application is debuggable."
