/**
 * @name Compose text field shows input in clear
 * @description A TextField uses VisualTransformation.None, so codes or secrets typed into it are visible on screen.
 * @kind problem
 * @problem.severity warning
 * @security-severity 4.0
 * @precision medium
 * @id mastg/android/compose-visual-transformation-none
 * @tags security
 *       external/cwe/cwe-549
 *       mastg/MASTG-TEST-0316
 */

import java
import MastgCommon

from Expr e
where
  (
    calledName(e) = "getNone" and
    e.(MethodCall).getMethod().getDeclaringType().getQualifiedName().matches("androidx.compose.ui.text.input.VisualTransformation%")
    or
    e.(FieldAccess).getField().hasName("None") and
    e.(FieldAccess).getField().getDeclaringType().getQualifiedName().matches("androidx.compose.ui.text.input.VisualTransformation%")
  ) and
  isAppSource(e.getFile())
select e, "Text field input is not masked."
