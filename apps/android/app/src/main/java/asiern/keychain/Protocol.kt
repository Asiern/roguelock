package asiern.keychain

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object Protocol {
    fun concat(vararg parts: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        parts.forEach { write(it) }
    }.toByteArray()

    fun u16(value: Int) = byteArrayOf((value ushr 8).toByte(), value.toByte())
    fun u32(value: Long) = ByteBuffer.allocate(4).putInt(value.toInt()).array()
    fun unsigned(b: Byte) = b.toInt() and 0xff
    fun read16(b: ByteArray, pos: Int) = unsigned(b[pos]) * 256 + unsigned(b[pos + 1])
    fun read32(b: ByteArray, pos: Int) = ByteBuffer.wrap(b, pos, 4).int.toLong() and 0xffffffffL
    fun slice(b: ByteArray, from: Int, to: Int) = b.copyOfRange(from, to)

    fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }

    fun proof(key: ByteArray, challenge: ByteArray, type: Int, seq: Int, userId: Int) =
        hmac(key, concat(challenge, byteArrayOf(type.toByte()), u16(seq), u16(userId)))

    fun fragment(message: ByteArray, maxFragment: Int): List<ByteArray> {
        require(maxFragment >= 2 && message.size <= 1024) { "Invalid fragment size" }
        val result = mutableListOf<ByteArray>()
        var offset = 0
        var index = 0
        do {
            val n = minOf(maxFragment - 1, message.size - offset)
            var header = index and 63
            if (offset == 0) header = header or 0x80
            if (offset + n == message.size) header = header or 0x40
            result += concat(byteArrayOf(header.toByte()), slice(message, offset, offset + n))
            offset += n
            index++
        } while (offset < message.size)
        return result
    }

    class Reassembler {
        private val buffer = ByteArrayOutputStream()
        private var active = false
        private var next = 0

        private fun reset() { buffer.reset(); active = false; next = 0 }

        @Synchronized
        fun feed(fragment: ByteArray): ByteArray? {
            if (fragment.isEmpty()) { reset(); throw IllegalArgumentException("Empty fragment") }
            val header = unsigned(fragment[0])
            if (header and 0x80 != 0) { reset(); active = true }
            if (!active || header and 63 != next || buffer.size() + fragment.size - 1 > 1024) {
                reset()
                throw IllegalArgumentException("Invalid fragment sequence")
            }
            buffer.write(fragment, 1, fragment.size - 1)
            next = (next + 1) and 63
            if (header and 0x40 == 0) return null
            return buffer.toByteArray().also { reset() }
        }
    }

    interface Channel {
        fun hello(): ByteArray?
        fun serverHello(record: ByteArray): ByteArray
        fun seal(message: ByteArray): ByteArray
        fun open(record: ByteArray): ByteArray
    }

    private fun checkAlert(record: ByteArray) {
        if (record.isNotEmpty() && unsigned(record[0]) == 0x15)
            throw IllegalArgumentException("Lock alert ${if (record.size > 1) unsigned(record[1]) else 0}")
    }

    class Plaintext : Channel {
        override fun hello(): ByteArray? = null
        override fun serverHello(record: ByteArray): ByteArray = error("Unexpected handshake")
        override fun seal(message: ByteArray) = concat(byteArrayOf(0x17), message)
        override fun open(record: ByteArray): ByteArray {
            checkAlert(record)
            require(record.isNotEmpty() && record[0] == 0x17.toByte()) { "Expected DATA" }
            return slice(record, 1, record.size)
        }
    }

    class Aead(psk: ByteArray) : Channel {
        private val psk = psk.clone()
        private val ephemeral = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        private var hello: ByteArray? = null
        private var txKey: ByteArray? = null
        private var rxKey: ByteArray? = null
        private var txCounter = 0L
        private var rxLast = -1L

        private fun coordinate(value: BigInteger): ByteArray {
            val raw = value.toByteArray()
            val result = ByteArray(32)
            val length = minOf(raw.size, 32)
            System.arraycopy(raw, raw.size - length, result, 32 - length, length)
            return result
        }

        override fun hello(): ByteArray {
            check(hello == null && txKey == null) { "Handshake already started" }
            val point = (ephemeral.public as ECPublicKey).w
            val random = ByteArray(16).also { SecureRandom().nextBytes(it) }
            return concat(byteArrayOf(0x16, 1, 1, 4), coordinate(point.affineX), coordinate(point.affineY), random)
                .also { hello = it.clone() }
        }

        override fun serverHello(record: ByteArray): ByteArray {
            checkAlert(record)
            val clientHello = hello
            require(clientHello != null && txKey == null && record.size == 115 &&
                record[0] == 0x16.toByte() && record[1] == 2.toByte() && record[2] == 4.toByte()) {
                "Malformed ServerHello"
            }
            val pub = slice(record, 2, 67)
            val random = slice(record, 67, 83)
            val parameters = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            val spec = parameters.getParameterSpec(ECParameterSpec::class.java)
            val point = ECPoint(BigInteger(1, slice(pub, 1, 33)), BigInteger(1, slice(pub, 33, 65)))
            val p = (spec.curve.field as ECFieldFp).p
            val x = point.affineX
            val y = point.affineY
            require(x < p && y < p && y.multiply(y).mod(p) ==
                x.multiply(x).multiply(x).add(spec.curve.a.multiply(x)).add(spec.curve.b).mod(p)) {
                "Invalid lock public key"
            }
            val agreement = KeyAgreement.getInstance("ECDH")
            agreement.init(ephemeral.private)
            agreement.doPhase(KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, spec)), true)
            val transcript = MessageDigest.getInstance("SHA-256").digest(concat(clientHello, pub, random))
            val prk = hmac(psk, agreement.generateSecret())
            val info = concat("roguelock/v1 aead".toByteArray(Charsets.UTF_8), transcript)
            var previous = byteArrayOf()
            var okm = byteArrayOf()
            for (i in 1..3) {
                previous = hmac(prk, concat(previous, info, byteArrayOf(i.toByte())))
                okm = concat(okm, previous)
            }
            require(MessageDigest.isEqual(hmac(slice(okm, 64, 96), transcript), slice(record, 83, 115))) {
                "Lock failed PSK authentication"
            }
            txKey = slice(okm, 0, 16)
            rxKey = slice(okm, 16, 32)
            hello = null
            return concat(byteArrayOf(0x16, 3), hmac(slice(okm, 32, 64), transcript))
        }

        override fun seal(message: ByteArray): ByteArray {
            val key = txKey
            check(key != null && txCounter < 0xffffffffL) { "Session unavailable or counter exhausted" }
            val counter = u32(txCounter++)
            val header = concat(byteArrayOf(0x17), counter)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, concat(ByteArray(8), counter)))
            cipher.updateAAD(header)
            return concat(header, cipher.doFinal(message))
        }

        override fun open(record: ByteArray): ByteArray {
            checkAlert(record)
            val key = rxKey
            require(key != null && record.size >= 21 && record[0] == 0x17.toByte()) { "Malformed DATA" }
            val counter = read32(record, 1)
            require(counter > rxLast) { "Replay detected" }
            val header = slice(record, 0, 5)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, concat(ByteArray(8), u32(counter))))
            cipher.updateAAD(header)
            val message = cipher.doFinal(slice(record, 5, record.size))
            rxLast = counter
            return message
        }
    }

    fun message(type: Int, seq: Int, payload: ByteArray) =
        concat(byteArrayOf(1, type.toByte()), u16(seq), u16(payload.size), payload)
}
