package com.jorianwoltjer.burptopythonrequests

object ShellLiteral {
    fun quote(input: String): String {
        if (!needsAnsiC(input)) {
            return "'$input'"
        }
        return "\$'${escapeAnsiC(input)}'"
    }

    fun quote(bytes: ByteArray): String {
        return if (isUtf8Text(bytes)) quote(String(bytes, Charsets.UTF_8)) else quoteBinary(bytes)
    }

    // Unlike an argv string, printf's output can contain NUL bytes.
    fun printBytes(bytes: ByteArray): String {
        val escaped = bytes.joinToString("") { byte ->
            when (val cp = byte.toInt() and 0xFF) {
                0x5C -> "\\\\"
                0x0A -> "\\n"
                0x0D -> "\\r"
                0x09 -> "\\t"
                in 0x20..0x7E -> cp.toChar().toString()
                else -> "\\x%02x".format(cp)
            }
        }
        return "printf %b ${quote(escaped)}"
    }

    private fun needsAnsiC(input: String): Boolean {
        return input.any { it == '\'' || it.isISOControl() }
    }

    private fun escapeAnsiC(input: String): String = buildString(input.length) {
        val codePoints = input.codePoints().iterator()
        while (codePoints.hasNext()) {
            append(escapeCodePoint(codePoints.nextInt()))
        }
    }

    private fun quoteBinary(bytes: ByteArray): String = buildString(bytes.size * 4) {
        append("\$'")
        for (byte in bytes) {
            append(escapeCodePoint(byte.toInt() and 0xFF, binary = true))
        }
        append("'")
    }

    private fun escapeCodePoint(cp: Int, binary: Boolean = false): String = when (cp) {
        0x07 -> "\\a"
        0x08 -> "\\b"
        0x1B -> "\\e"
        0x0C -> "\\f"
        0x0A -> "\\n"
        0x0D -> "\\r"
        0x09 -> "\\t"
        0x0B -> "\\v"
        0x5C -> "\\\\"
        0x27 -> "\\'"
        in 0x20..0x7E -> cp.toChar().toString()
        else -> when {
            binary || cp <= 0x7F -> "\\x%02x".format(cp)
            !Character.isISOControl(cp) -> String(Character.toChars(cp))
            cp <= 0xFFFF -> "\\u%04x".format(cp)
            else -> "\\U%08x".format(cp)
        }
    }

    private fun isUtf8Text(bytes: ByteArray): Boolean {
        if (bytes.any { it == 0.toByte() }) {
            return false
        }
        val decoded = String(bytes, Charsets.UTF_8)
        return decoded.toByteArray(Charsets.UTF_8).contentEquals(bytes)
    }
}
