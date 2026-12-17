package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.core.Range
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.requests.HttpRequest

/** Maps Burp's byte offsets to the request fields that survive conversion. */
internal class FfufSelection(request: HttpRequest, offsets: Range?) {
    // Latin-1 keeps string indices identical to byte offsets, including for UTF-8 bodies.
    private val raw = if (offsets == null) "" else request.toByteArray().bytes.toString(Charsets.ISO_8859_1)
    private val start = offsets?.startIndexInclusive() ?: -1
    private val end = offsets?.endIndexExclusive() ?: -1
    private val valid = start >= 0 && end > start && end <= raw.length &&
        raw.substring(start, end).none { it == '\r' || it == '\n' }
    private val bodyOffset = if (valid) request.bodyOffset() else 0
    private val head = raw.take(bodyOffset)
    private val requestLine = REQUEST_LINE.find(head)
    private val headers = HEADER.findAll(head, (head.indexOf('\n') + 1).coerceAtLeast(0)).toList()

    var replaced = false
        private set

    fun url(value: String): String {
        val target = requestLine?.groups?.get(2) ?: return value
        if (!contains(target.range.first, target.value.length)) return value
        val bytes = value.toByteArray()
        val original = bytes.toString(Charsets.ISO_8859_1)
        // The origin is synthesized, not part of an origin-form request target.
        if (!original.endsWith(target.value)) return value
        val prefix = bytes.copyOfRange(0, bytes.size - target.value.length)
        return (prefix + replace(target.value.toByteArray(Charsets.ISO_8859_1), target.range.first))
            .toString(Charsets.UTF_8)
    }

    fun method(value: String): String = replace(value, requestLine?.groups?.get(1)?.range?.first ?: -1)

    fun body(value: ByteArray): ByteArray = replace(value, bodyOffset)

    fun headerSelected(index: Int, header: HttpHeader): Boolean {
        val source = headerSource(index, header) ?: return false
        return contains(source.range.first, source.value.length)
    }

    fun cookieAsHeader(index: Int, header: HttpHeader): Boolean {
        val source = headerSource(index, header) ?: return false
        return headerSelected(index, header) && !contains(source.groups[2]!!.range.first, header.value().toByteArray().size)
    }

    fun header(index: Int, header: HttpHeader): String {
        val name = header.name()
        val value = header.value()
        val source = headerSource(index, header) ?: return "$name: $value"
        val nameStart = source.groups[1]!!.range.first
        val valueStart = source.groups[2]!!.range.first
        return when {
            contains(nameStart, name.toByteArray().size) -> "${replace(name, nameStart)}: $value"
            contains(valueStart, value.toByteArray().size) -> "$name: ${replace(value, valueStart)}"
            else -> replace("$name: $value", source.range.first)
        }
    }

    fun cookie(index: Int, header: HttpHeader): String =
        replace(header.value(), headerSource(index, header)?.groups?.get(2)?.range?.first ?: -1)

    private fun headerSource(index: Int, header: HttpHeader): MatchResult? {
        val source = headers.getOrNull(index) ?: return null
        // Do not guess if Burp's parsed headers do not line up with the raw message.
        return source.takeIf {
            it.groupValues[1] == header.name().toByteArray().toString(Charsets.ISO_8859_1) &&
                it.groupValues[2].trimEnd(' ', '\t') == header.value().toByteArray().toString(Charsets.ISO_8859_1)
        }
    }

    private fun contains(offset: Int, length: Int): Boolean =
        valid && offset >= 0 && start >= offset && end <= offset + length

    private fun replace(value: String, offset: Int): String =
        replace(value.toByteArray(), offset).toString(Charsets.UTF_8)

    private fun replace(value: ByteArray, offset: Int): ByteArray {
        if (replaced || !contains(offset, value.size)) return value
        if (!raw.regionMatches(offset, value.toString(Charsets.ISO_8859_1), 0, value.size)) return value
        replaced = true
        return value.copyOfRange(0, start - offset) + "FUZZ".toByteArray() + value.copyOfRange(end - offset, value.size)
    }

    private companion object {
        val REQUEST_LINE = Regex("^([^ \\t\\r\\n]+)[ \\t]+([^ \\t\\r\\n]+)")
        val HEADER = Regex("(?m)^([^:\\r\\n]+):[ \\t]*([^\\r\\n]*)")
    }
}
