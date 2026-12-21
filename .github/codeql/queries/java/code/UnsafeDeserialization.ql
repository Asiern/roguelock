/**
 * @name Java deserialization of untrusted data
 * @description ObjectInputStream.readObject or getSerializableExtra deserialises data that may come from another app.
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision medium
 * @id mastg/android/unsafe-deserialization
 * @tags security
 *       external/cwe/cwe-502
 *       mastg/MASTG-TEST-0337
 */

import java
import MastgCommon

from MethodCall mc
where
  (
    callsMethod(mc, "java.io", "ObjectInputStream", ["readObject", "readUnshared"])
    or
    callsMethod(mc, "android.content", "Intent", "getSerializableExtra")
    or
    callsMethod(mc, "android.os", "Bundle", "getSerializable")
  ) and
  isAppSource(mc.getFile())
select mc, "Serialized Java object is deserialised."
