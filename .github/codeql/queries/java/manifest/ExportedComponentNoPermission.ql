/**
 * @name Exported component without permission
 * @description An activity, service, receiver or provider is exported without android:permission, so any app can reach it.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision medium
 * @id mastg/android/exported-component-no-permission
 * @tags security
 *       external/cwe/cwe-926
 *       mastg/MASTG-TEST-0364
 */

import java
import MastgCommon

from XmlElement e, XmlAttribute exported
where
  isUnprotectedExportedComponent(e) and
  not isLauncherComponent(e) and
  exported = androidAttr(e, "exported")
select exported, "The " + e.getName() + " " + androidAttr(e, "name").getValue() + " is exported without a permission."
