/**
 * @name FileProvider shares a whole directory
 * @description A FileProvider paths entry uses root-path or path ".", exposing every file under it.
 * @kind problem
 * @problem.severity warning
 * @security-severity 6.5
 * @precision high
 * @id mastg/android/fileprovider-broad-paths
 * @tags security
 *       external/cwe/cwe-668
 *       mastg/MASTG-TEST-0357
 */

import java
import MastgCommon

predicate isBroadPath(XmlElement p) {
  isAppXml(p.getFile()) and
  p.getParent().(XmlElement).getName() = "paths" and
  (
    p.getName() = "root-path"
    or
    p.getName().matches("%-path") and p.getAttributeValue("path") = [".", "", "/"]
  )
}

/** Authority of a FileProvider whose paths resource is broad. */
string broadAuthority() {
  exists(XmlElement provider, XmlElement meta, XmlElement p |
    provider.getName() = "provider" and
    isAppXml(provider.getFile()) and
    meta = provider.getAChild("meta-data") and
    androidAttr(meta, "name").getValue() = "android.support.FILE_PROVIDER_PATHS" and
    androidAttr(meta, "resource").getValue() = "@xml/" + p.getFile().getStem() and
    isBroadPath(p) and
    result = androidAttr(provider, "authorities").getValue()
  )
}

from Location loc, string msg
where
  exists(XmlElement p | isBroadPath(p) and loc = p.getLocation()) and
  msg = "FileProvider path exposes an entire directory."
  or
  exists(MethodCall mc |
    mc.getMethod().hasName("getUriForFile") and
    mc.getMethod().getDeclaringType().hasName("FileProvider") and
    mc.getArgument(1).(StringLiteral).getValue() = broadAuthority() and
    isAppSource(mc.getFile()) and
    loc = mc.getLocation()
  ) and
  msg = "URI is granted through a FileProvider that exposes entire directories."
select loc, msg
