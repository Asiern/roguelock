package asiern.keychain

internal class LockSession(
    private val link: BleLink,
    private val channel: Protocol.Channel,
    private val trace: (Boolean, ByteArray) -> Unit
) {
    private var sequence = 0

    fun handshake() {
        channel.hello()?.let { link.send(it); link.send(channel.serverHello(link.receive())) }
    }

    private fun request(type: Int, payload: ByteArray = byteArrayOf()) = exchange(type, ++sequence, payload)

    private fun exchange(type: Int, seq: Int, payload: ByteArray): ByteArray {
        val request = Protocol.message(type, seq, payload)
        trace(true, request)
        link.send(channel.seal(request))
        while (true) {
            val response = channel.open(link.receive())
            trace(false, response)
            require(response.size >= 6 && Protocol.unsigned(response[0]) == 1 &&
                Protocol.read16(response, 4) == response.size - 6) { "Malformed lock message" }
            val responseType = Protocol.unsigned(response[1])
            if (responseType == 0x80) continue
            require(responseType == (type or 0x40) && Protocol.read16(response, 2) == seq) { "Unexpected lock response" }
            require(response.size > 6) { "Missing response status" }
            val status = Protocol.unsigned(response[6])
            check(status == 0) { "Lock rejected request: $status" }
            return Protocol.slice(response, 7, response.size)
        }
    }

    fun info(): String {
        val body = request(1)
        require(body.size >= 8 && body.size == 8 + Protocol.unsigned(body[7]) && Protocol.unsigned(body[6]) <= 1) {
            "Malformed lock info"
        }
        return String(body, 8, body.size - 8, Charsets.UTF_8) +
            " fw ${Protocol.unsigned(body[1])}.${Protocol.unsigned(body[2])}.${Protocol.unsigned(body[3])} ${state(body[6])}"
    }

    fun actuate(unlock: Boolean, userKey: ByteArray): String {
        val challenge = request(2)
        require(challenge.size == 16) { "Invalid challenge" }
        val type = if (unlock) 0x10 else 0x11
        val seq = ++sequence
        val result = exchange(type, seq, Protocol.concat(Protocol.u16(1), Protocol.proof(userKey, challenge, type, seq, 1)))
        require(result.isNotEmpty() && Protocol.unsigned(result[0]) <= 1) { "Invalid lock state" }
        return state(result[0])
    }

    private fun state(value: Byte) = if (value == 0.toByte()) "locked" else "unlocked"
}
