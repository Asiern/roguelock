package asiern.keychain

import java.util.HexFormat

fun main() {
    val hex = HexFormat.of()
    var channel: Protocol.Channel = Protocol.Plaintext()
    val reassembler = Protocol.Reassembler()
    generateSequence(::readLine).forEach { line ->
        try {
            val parts = line.split(' ')
            val result = when (parts[0]) {
                "mode" -> {
                    channel = if (parts[1] == "aead") Protocol.Aead(hex.parseHex(parts[2])) else Protocol.Plaintext()
                    "ok"
                }
                "hello" -> channel.hello()?.let(hex::formatHex) ?: "none"
                "server" -> hex.formatHex(channel.serverHello(hex.parseHex(parts[1])))
                "seal" -> hex.formatHex(channel.seal(hex.parseHex(parts[1])))
                "open" -> hex.formatHex(channel.open(hex.parseHex(parts[1])))
                "proof" -> hex.formatHex(Protocol.proof(hex.parseHex(parts[1]), hex.parseHex(parts[2]),
                    parts[3].toInt(), parts[4].toInt(), parts[5].toInt()))
                "frag" -> Protocol.fragment(hex.parseHex(parts.getOrElse(2) { "" }), parts[1].toInt())
                    .joinToString(",") { hex.formatHex(it) }
                "feed" -> reassembler.feed(hex.parseHex(parts[1]))?.let { "message:${hex.formatHex(it)}" } ?: "pending"
                else -> throw IllegalArgumentException("Unknown command")
            }
            println(result)
        } catch (error: Exception) {
            println("err ${error.javaClass.simpleName}")
        }
    }
}
