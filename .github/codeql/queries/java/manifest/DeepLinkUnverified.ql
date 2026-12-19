/**
 * @name Browsable deep link without verification
 * @description A BROWSABLE VIEW intent filter declares a custom scheme, or http(s) links without android:autoVerify, so other apps can claim the link.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.5
 * @precision high
 * @id mastg/android/deep-link-unverified
 * @tags security
 *       external/cwe/cwe-939
 *       mastg/MASTG-TEST-0393
 */

import java
import MastgCommon

from XmlElement filter, string msg
where
  isAppXml(filter.getFile()) and
  filter.getName() = "intent-filter" and
  androidAttr(filter.getAChild("action"), "name").getValue() = "android.intent.action.VIEW" and
  androidAttr(filter.getAChild("category"), "name").getValue() = "android.intent.category.BROWSABLE" and
  (
    androidAttr(filter.getAChild("data"), "scheme").getValue() = ["http", "https"] and
    not androidAttr(filter, "autoVerify").getValue() = "true" and
    msg = "HTTP(S) deep link is not verified with android:autoVerify."
    or
    exists(string scheme |
      scheme = androidAttr(filter.getAChild("data"), "scheme").getValue() and
      not scheme = ["http", "https"] and
      msg = "Custom URL scheme \"" + scheme + "\" can be registered by any app."
    )
  )
select filter, msg
