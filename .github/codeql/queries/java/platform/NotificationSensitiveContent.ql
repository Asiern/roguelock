/**
 * @name Sensitive data shown in a notification
 * @description A secret or personal value reaches notification text, which appears in the shade, on the lock screen and to notification listeners.
 * @kind problem
 * @problem.severity warning
 * @security-severity 5.5
 * @precision medium
 * @id mastg/android/notification-sensitive-content
 * @tags security
 *       external/cwe/cwe-359
 *       mastg/MASTG-TEST-0315
 */

import java
import MastgCommon

predicate isNotificationBuilder(RefType t) {
  t.getQualifiedName() =
    ["android.app.Notification$Builder", "androidx.core.app.NotificationCompat$Builder",
     "android.app.Notification$BigTextStyle", "androidx.core.app.NotificationCompat$BigTextStyle"]
}

predicate textSink(MethodCall mc, Expr arg) {
  isNotificationBuilder(mc.getMethod().getDeclaringType()) and
  calledName(mc) = ["setContentTitle", "setContentText", "setSubText", "setTicker", "bigText", "setBigContentTitle", "setSummaryText"] and
  arg = mc.getArgument(0)
}

module ContentConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof SensitiveDataExpr }

  predicate isSink(DataFlow::Node n) { textSink(_, n.asExpr()) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinTaintStep(a, b) }
}

module ContentFlow = TaintTracking::Global<ContentConfig>;

predicate leakySetter(MethodCall mc) { exists(Expr arg | textSink(mc, arg) and ContentFlow::flowToExpr(arg)) }

from MethodCall mc, string msg
where
  isAppSource(mc.getFile()) and
  (
    leakySetter(mc) and msg = "Sensitive value is placed in notification text."
    or
    // NotificationManager.notify(id, builder.build()) for a builder that received sensitive text.
    callsMethod(mc, "android.app", "NotificationManager", "notify") and
    exists(MethodCall build, Variable builder, MethodCall setter |
      build = mc.getAnArgument() and
      calledName(build) = "build" and
      receiverOf(build) = builder.getAnAccess() and
      receiverOf(setter) = builder.getAnAccess() and
      leakySetter(setter)
    ) and
    msg = "Notification with sensitive content is posted."
  )
select mc, msg
