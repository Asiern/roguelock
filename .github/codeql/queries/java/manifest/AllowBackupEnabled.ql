/**
 * @name Backup enabled in the manifest
 * @description android:allowBackup="true" lets app data leave the sandbox through backup and device transfer.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/manifest-allow-backup
 * @tags security
 *       external/cwe/cwe-530
 *       mastg/MASTG-TEST-0262
 */

import java
import MastgCommon

from XmlAttribute a
where
  a = androidAttr(_, "allowBackup") and
  a.getElement().getName() = "application" and
  a.getValue() = "true" and
  isAppXml(a.getElement().getFile())
select a, "Application data can be backed up."
