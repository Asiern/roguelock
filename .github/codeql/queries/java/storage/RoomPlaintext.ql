/**
 * @name Sensitive entity stored in plaintext Room database
 * @description A Room @Insert/@Update/@Upsert stores an @Entity with secret or personal fields in an unencrypted database.
 * @kind problem
 * @problem.severity error
 * @security-severity 6.5
 * @precision high
 * @id mastg/android/room-plaintext
 * @tags security
 *       external/cwe/cwe-312
 *       mastg/MASTG-TEST-0306
 */

import java
import MastgCommon

class SensitiveEntity extends Class {
  SensitiveEntity() {
    this.getAnAnnotation().getType().hasQualifiedName("androidx.room", "Entity") and
    exists(Field f | f.getDeclaringType() = this | isSecretName(f.getName()) or isPiiName(f.getName()))
  }
}

from MethodCall mc
where
  mc.getMethod().getAnAnnotation().getType().hasQualifiedName("androidx.room", ["Insert", "Update", "Upsert"]) and
  mc.getAnArgument().getType() instanceof SensitiveEntity and
  isAppSource(mc.getFile())
select mc, "Entity with sensitive fields is stored in an unencrypted Room database."
