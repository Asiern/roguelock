/**
 * @name Dangerous or special permission requested
 * @description The app declares or requests a runtime-dangerous or special-access permission that needs justification.
 * @kind problem
 * @problem.severity recommendation
 * @security-severity 3.0
 * @precision medium
 * @id mastg/android/dangerous-permission
 * @tags security
 *       external/cwe/cwe-250
 *       mastg/MASTG-TEST-0254
 */

import java
import MastgCommon

bindingset[p]
string permissionKind(string p) {
  p.regexpCapture("android\\.permission\\.(.*)", 1) =
    [
      "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
      "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO",
      "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS", "READ_CALL_LOG",
      "WRITE_CALL_LOG", "ADD_VOICEMAIL", "USE_SIP", "PROCESS_OUTGOING_CALLS", "BODY_SENSORS",
      "BODY_SENSORS_BACKGROUND", "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_WAP_PUSH", "RECEIVE_MMS",
      "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "ACCESS_MEDIA_LOCATION", "ACTIVITY_RECOGNITION",
      "POST_NOTIFICATIONS", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
      "READ_MEDIA_VISUAL_USER_SELECTED", "NEARBY_WIFI_DEVICES", "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT",
      "BLUETOOTH_ADVERTISE", "UWB_RANGING"
    ] and
  result = "dangerous"
  or
  p.regexpCapture("android\\.permission\\.(.*)", 1) =
    [
      "SYSTEM_ALERT_WINDOW", "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS", "REQUEST_INSTALL_PACKAGES",
      "PACKAGE_USAGE_STATS", "BIND_ACCESSIBILITY_SERVICE", "SCHEDULE_EXACT_ALARM"
    ] and
  result = "special-access"
}

from Location loc, string perm
where
  exists(XmlElement e |
    isAppXml(e.getFile()) and
    e.getName() = ["uses-permission", "uses-permission-sdk-23"] and
    perm = androidAttr(e, "name").getValue() and
    loc = e.getLocation()
  )
  or
  exists(MethodCall mc, StringLiteral l |
    mc.getMethod().hasName(["requestPermissions", "launch"]) and
    l.getParent+() = mc and
    perm = l.getValue() and
    isAppSource(mc.getFile()) and
    loc = l.getLocation()
  )
select loc, "Requests the " + permissionKind(perm) + " permission " + perm + "."
