/**
 * @name Backup rules include the whole data domain
 * @description A backup or data-extraction <include> covers an entire domain (path "."), so sensitive files are backed up.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.0
 * @precision high
 * @id mastg/android/backup-rules-include-all
 * @tags security
 *       external/cwe/cwe-530
 *       mastg/MASTG-TEST-0216
 */

import java
import MastgCommon

from XmlElement inc
where
  isAppXml(inc.getFile()) and
  inc.getName() = "include" and
  inc.getParent+().(XmlElement).getName() = ["full-backup-content", "cloud-backup", "device-transfer"] and
  (inc.getAttributeValue("path") = [".", "", "/"] or not exists(inc.getAttribute("path")))
select inc, "Backup includes the entire \"" + inc.getAttributeValue("domain") + "\" domain."
