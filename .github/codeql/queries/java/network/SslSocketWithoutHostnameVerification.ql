/**
 * @name SSLSocket used without hostname verification
 * @description An SSLSocket from SSLSocketFactory is never checked with HostnameVerifier.verify or endpoint identification.
 * @kind problem
 * @problem.severity error
 * @security-severity 7.5
 * @precision medium
 * @id mastg/android/sslsocket-no-hostname-verification
 * @tags security
 *       external/cwe/cwe-297
 *       mastg/MASTG-TEST-0234
 */

import java
import MastgCommon

class CreateSslSocket extends MethodCall {
  CreateSslSocket() {
    this.getMethod().hasName("createSocket") and
    this.getQualifier().getType().(RefType).getASourceSupertype*().hasQualifiedName("javax.net.ssl", "SSLSocketFactory")
  }
}

module SocketConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n.asExpr() instanceof CreateSslSocket }

  predicate isSink(DataFlow::Node n) {
    exists(MethodCall mc | n.asExpr() = mc.getQualifier() |
      mc.getMethod().hasName(["getSession", "setSSLParameters"])
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) { kotlinValueStep(a, b) }
}

module SocketFlow = DataFlow::Global<SocketConfig>;

predicate isVerified(CreateSslSocket create) {
  exists(DataFlow::Node sink, MethodCall use | SocketFlow::flow(DataFlow::exprNode(create), sink) |
    sink.asExpr() = use.getQualifier() and
    (
      use.getMethod().hasName("getSession") and
      exists(MethodCall verify |
        callsMethod(verify, "javax.net.ssl", "HostnameVerifier", "verify") and
        DataFlow::localExprFlow(use, verify.getArgument(1))
      )
      or
      use.getMethod().hasName("setSSLParameters") and
      exists(MethodCall ep |
        ep.getMethod().hasName("setEndpointIdentificationAlgorithm") and
        ep.getEnclosingCallable() = use.getEnclosingCallable()
      )
    )
  )
}

from CreateSslSocket create
where not isVerified(create) and isAppSource(create.getFile())
select create, "SSLSocket is used without verifying the server hostname."
