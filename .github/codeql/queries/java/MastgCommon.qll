/**
 * Shared predicates for the MASTG Android custom queries.
 *
 * Kotlin inlines Java `static final` and `const val` constants, so queries
 * match literal values (e.g. 0x8000 for DEVICE_CREDENTIAL) rather than field
 * names. Kotlin extension calls carry their receiver as argument 0.
 */

import java
import semmle.code.java.dataflow.DataFlow
import semmle.code.java.dataflow.TaintTracking

/** Holds if `f` is hand-written app source rather than a generated or build artefact. */
predicate isAppSource(File f) {
  f.getRelativePath().matches("%src/main/%") and
  not f.getRelativePath().matches("%/build/%")
}

/** The receiver of `mc`; for Kotlin extension calls this is an argument, not the qualifier. */
Expr receiverOf(MethodCall mc) {
  if mc.getMethod() instanceof ExtensionMethod
  then result = mc.getArgument(mc.getMethod().(ExtensionMethod).getExtensionReceiverParameterIndex())
  else
    // Library extensions are not always marked as such; they are static members of `*Kt` facades.
    if mc.getMethod().isStatic() and mc.getMethod().getDeclaringType().getName().matches("%Kt")
    then result = mc.getArgument(0)
    else result = mc.getQualifier()
}

/** The name of the method `mc` calls, without the `$default` suffix Kotlin adds for default arguments. */
string calledName(MethodCall mc) { result = mc.getMethod().getName().regexpReplaceAll("\\$default$", "") }

/** Holds if `mc` calls a method named `name` declared in `pkg.type` or one of its subtypes. */
bindingset[pkg, type, name]
predicate callsMethod(MethodCall mc, string pkg, string type, string name) {
  calledName(mc) = name and
  mc.getMethod().getDeclaringType().getASourceSupertype*().hasQualifiedName(pkg, type)
}

/** Holds if `name` looks like a secret: credentials, tokens, one-time codes, card data. */
bindingset[name]
predicate isSecretName(string name) {
  name.regexpMatch("(?i).*(passw|passphrase|passcode|secret|token|otp|credential|cvv|cardnumber|card_number|apikey|api_key|privatekey|recovery|pincode|presharedkey).*") and
  not name.regexpMatch("(?i)(.*_key|key_.*|extra_.*|.*hint.*|.*label.*|.*length|.*view|.*field|.*input|.*button|.*layout|.*encrypt.*|.*hash.*|.*cipher.*|.*digest.*)")
}

/** Holds if `name` looks like personal data. */
bindingset[name]
predicate isPiiName(string name) {
  name.regexpMatch("(?i).*(email|phone|address|birth|ssn|accountnumber|iban).*") and
  not name.regexpMatch("(?i)(.*_key|key_.*|extra_.*|.*hint.*|.*label.*|.*view|.*field|.*input|.*button|.*layout)")
}

/** Holds if `name` looks like cryptographic material. */
bindingset[name]
predicate isCryptoMaterialName(string name) {
  name.regexpMatch("(?i)(iv|ivbytes|salt|nonce|.*secretkey.*|.*keymaterial.*|.*privatekey.*|.*keybytes.*)")
}

/** Holds if `name` looks like a value whose security depends on unpredictability. */
bindingset[name]
predicate isSecurityValueName(string name) {
  isSecretName(name) or
  name.regexpMatch("(?i).*(nonce|seed|salt|session|csrf|resetcode|challenge).*") or
  name.regexpMatch("iv|.*Iv|iv[A-Z].*|.*IV.*")
}

/** The variable, Kotlin property or getter-style method name read by `e`. */
string accessedName(Expr e) {
  result = e.(VarAccess).getVariable().getName()
  or
  exists(MethodCall mc | mc = e and mc.getNumArgument() = 0 |
    result = mc.getMethod().getName().regexpCapture("(?:get|load|read)([A-Z].*)", 1)
    or
    result = mc.getMethod().getName() and
    not mc.getMethod().getName().regexpMatch("(get|load|read|is|has|set|to)[A-Z].*")
  )
}

private predicate isDataLike(Expr e) {
  not e.getType().(RefType).getASourceSupertype*().hasQualifiedName("android.view", "View") and
  not e.getType().hasName(["boolean", "Boolean", "SharedPreferences", "Context"])
}

/** An expression that reads a secret value. */
class SecretExpr extends Expr {
  SecretExpr() { isSecretName(accessedName(this)) and isDataLike(this) }
}

/** An expression that reads a secret or personal-data value. */
class SensitiveDataExpr extends Expr {
  SensitiveDataExpr() {
    (isSecretName(accessedName(this)) or isPiiName(accessedName(this))) and isDataLike(this)
  }
}

/** Integer value of `e` when it is a literal or a bitwise-or of literals. */
int intValue(Expr e) {
  result = e.(CompileTimeConstantExpr).getIntValue()
  or
  exists(OrBitwiseExpr o | o = e |
    result = intValue(o.getLeftOperand()).bitOr(intValue(o.getRightOperand()))
  )
}

/**
 * Value-preserving steps through Kotlin scope functions, collection builders,
 * map lookups and `when` expressions, which the default models do not cover.
 */
predicate kotlinValueStep(DataFlow::Node a, DataFlow::Node b) {
  exists(MethodCall mc, LambdaExpr le, string n |
    n = calledName(mc) and
    le = mc.getAnArgument() and
    mc.getMethod().getDeclaringType().getPackage().getName().matches("kotlin%")
  |
    n =
      [
        "use", "let", "also", "apply", "run", "takeIf", "takeUnless", "forEach", "any", "all",
        "none", "map", "filter", "first", "firstOrNull", "find", "onEach"
      ] and
    a.asExpr() = receiverOf(mc) and
    b.asParameter() = le.asMethod().getParameter(0)
    or
    n = ["use", "let", "run", "with", "runCatching"] and
    exists(ReturnStmt r | r.getEnclosingCallable() = le.asMethod() and a.asExpr() = r.getExpr()) and
    b.asExpr() = mc
    or
    n = ["apply", "also"] and a.asExpr() = receiverOf(mc) and b.asExpr() = mc
  )
  or
  // Collection and pair builders: element -> collection.
  exists(MethodCall mc |
    mc.getMethod().getName() =
      ["listOf", "arrayOf", "setOf", "mutableListOf", "mapOf", "hashMapOf", "mutableMapOf", "to"] and
    a.asExpr() = mc.getAnArgument().getAChildExpr*() and
    b.asExpr() = mc
  )
  or
  exists(ArrayCreationExpr arr | a.asExpr() = arr.getInit().getAnInit() and b.asExpr() = arr)
  or
  // Lookups: collection -> element.
  exists(MethodCall mc |
    mc.getMethod().getName() = ["get", "getValue", "getOrDefault", "getOrNull", "elementAt"] and
    a.asExpr() = receiverOf(mc) and
    b.asExpr() = mc
  )
  or
  // Kotlin `when`/elvis results and the statement-expressions that wrap them.
  exists(StmtExpr se | b.asExpr() = se |
    a.asExpr() = se.getStmt().(BlockStmt).getLastStmt().(ExprStmt).getExpr()
    or
    a.asExpr() = se.getStmt().(ExprStmt).getExpr()
  )
  or
  // Kotlin property getters (including companion-object properties) return their initializer.
  exists(Field f, AssignExpr init, MethodCall getter |
    init.getDest().(VarAccess).getVariable() = f and
    a.asExpr() = init.getRhs() and
    b.asExpr() = getter and
    getter.getNumArgument() = 0 and
    getter.getMethod().getName().regexpMatch("get" + f.getName().prefix(1).toUpperCase() + f.getName().suffix(1) + "(\\$.*)?") and
    (
      f.getDeclaringType() = getter.getMethod().getDeclaringType() or
      f.getDeclaringType() = getter.getMethod().getDeclaringType().(NestedType).getEnclosingType()
    )
  )
  or
  exists(WhenExpr w, WhenBranch br | br = w.getBranch(_) and b.asExpr() = w |
    a.asExpr() = br.getRhs().(ExprStmt).getExpr()
    or
    a.asExpr() = br.getRhs().(BlockStmt).getLastStmt().(ExprStmt).getExpr()
  )
}

/** Taint steps for byte/number conversions and arithmetic that the defaults miss in Kotlin. */
predicate kotlinTaintStep(DataFlow::Node a, DataFlow::Node b) {
  kotlinValueStep(a, b)
  or
  exists(MethodCall mc | b.asExpr() = mc |
    mc.getMethod().getName().regexpMatch("to[A-Z].*|encodeToByteArray|getBytes|copyOf.*|plus") and
    a.asExpr() = [receiverOf(mc), mc.getAnArgument()]
    or
    mc.getMethod().getDeclaringType().getPackage().getName() = ["java.lang", "kotlin", "kotlin.text"] and
    mc.getMethod().isStatic() and
    a.asExpr() = mc.getAnArgument()
    or
    mc.getMethod().getName() = ["get", "charAt", "elementAt"] and a.asExpr() = mc.getAnArgument()
  )
  or
  exists(BinaryExpr bin | b.asExpr() = bin and a.asExpr() = bin.getAnOperand() |
    not bin instanceof ComparisonExpr and
    not bin instanceof EqualityTest and
    not bin instanceof AndLogicalExpr and
    not bin instanceof OrLogicalExpr
  )
  or
  exists(ArrayAccess acc | a.asExpr() = acc.getIndexExpr() and b.asExpr() = acc)
}

/** Holds if `f` is a hand-written Android XML resource or manifest. */
predicate isAppXml(XmlFile f) { isAppSource(f) }

/** The `android:`-namespaced attribute `name` of `e`. */
XmlAttribute androidAttr(XmlElement e, string name) {
  result = e.getAnAttribute() and
  result.getName() = name and
  result.getNamespace().getPrefix() = "android"
}

/** Holds if manifest component `e` is explicitly exported without a permission guard. */
predicate isUnprotectedExportedComponent(XmlElement e) {
  isAppXml(e.getFile()) and
  e.getFile().getBaseName() = "AndroidManifest.xml" and
  e.getName() = ["activity", "activity-alias", "service", "receiver", "provider"] and
  androidAttr(e, "exported").getValue() = "true" and
  not exists(androidAttr(e, ["permission", "readPermission", "writePermission"]))
}

/** Holds if manifest component `e` is the launcher entry point. */
predicate isLauncherComponent(XmlElement e) {
  exists(XmlElement filter | filter = e.getAChild() and filter.getName() = "intent-filter" |
    androidAttr(filter.getAChild("action"), "name").getValue() = "android.intent.action.MAIN" and
    androidAttr(filter.getAChild("category"), "name").getValue() = "android.intent.category.LAUNCHER"
  )
}

/** A call inside the lambda or anonymous class passed as `arg`. */
MethodCall callInsideListener(Expr arg) {
  exists(LambdaExpr le | le = arg.getAChildExpr*() and result.getEnclosingCallable() = le.asMethod())
  or
  exists(AnonymousClass ac |
    ac.getClassInstanceExpr() = arg.getAChildExpr*() and result.getEnclosingCallable().getDeclaringType() = ac
  )
}

/** The variable initialised by `EditText(...).apply { ... }` whose lambda encloses `c`, if any. */
LocalVariableDecl appliedVariable(Call c) {
  exists(MethodCall apply, LambdaExpr le, LocalVariableDeclExpr d |
    calledName(apply) = "apply" and
    le = apply.getAnArgument() and
    c.getEnclosingCallable() = le.asMethod() and
    d.getInit().getAChildExpr*() = apply and
    result = d.getVariable()
  )
}

/** An `Intent` construction that names no target component (an implicit intent). */
class ImplicitIntentCreation extends ClassInstanceExpr {
  ImplicitIntentCreation() {
    this.getConstructedType().hasQualifiedName("android.content", "Intent") and
    not exists(Expr arg | arg = this.getAnArgument() |
      arg.getType().(RefType).getSourceDeclaration().hasQualifiedName("java.lang", "Class") or
      arg.getType().(RefType).hasQualifiedName("android.content", ["ComponentName", "Intent"])
    )
  }
}

/** Value steps along `Intent` builder chains and Kotlin scope functions. */
predicate intentStep(DataFlow::Node a, DataFlow::Node b) {
  kotlinValueStep(a, b)
  or
  exists(MethodCall mc | b.asExpr() = mc and a.asExpr() = receiverOf(mc) |
    mc.getMethod().getReturnType().(RefType).hasQualifiedName("android.content", "Intent") and
    mc.getMethod().getDeclaringType().hasQualifiedName("android.content", "Intent")
  )
}

/** Holds if `e` is the receiver of a call that pins an intent to a component or package. */
predicate makesIntentExplicit(Expr e) {
  exists(MethodCall mc | e = receiverOf(mc) |
    callsMethod(mc, "android.content", "Intent", ["setComponent", "setClass", "setClassName", "setPackage", "setSelector"])
  )
  or
  // `intent.apply { setPackage(...) }`: the call inside the lambda has an implicit receiver.
  exists(MethodCall apply, LambdaExpr le, MethodCall inner |
    calledName(apply) = "apply" and
    e = receiverOf(apply) and
    le = apply.getAnArgument() and
    inner.getEnclosingCallable() = le.asMethod() and
    callsMethod(inner, "android.content", "Intent", ["setComponent", "setClass", "setClassName", "setPackage", "setSelector"])
  )
}

/** A source class declared by a manifest component exported without a permission. */
class UnprotectedComponentClass extends Class {
  XmlElement component;

  UnprotectedComponentClass() {
    isUnprotectedExportedComponent(component) and
    this.fromSource() and
    exists(string name | name = androidAttr(component, "name").getValue() |
      this.getName() = name.regexpCapture("(?:.*\\.)?([^.]+)", 1)
    )
  }

  /** Gets the manifest element kind: activity, service, receiver or provider. */
  string getKind() { result = component.getName() }
}
