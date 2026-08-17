package com.jorianwoltjer.burptopythonrequests

import com.fasterxml.jackson.core.JsonParser
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper

object PythonLiteral {
    private val OBJECT_MAPPER = ObjectMapper().enable(JsonParser.Feature.ALLOW_NON_NUMERIC_NUMBERS)

    fun quoteString(input: String): String = quoteLiteral(input, bytes = false)

    fun escapeBytes(input: ByteArray): String =
        quoteLiteral(input.toString(Charsets.ISO_8859_1), bytes = true)

    fun quoteBody(bytes: ByteArray): String {
        return if (isUtf8Text(bytes)) quoteString(String(bytes, Charsets.UTF_8)) else escapeBytes(bytes)
    }

    fun toPythonLiteral(json: String): String = toPythonLiteral(OBJECT_MAPPER.readTree(json))

    fun formatStringMapping(entries: List<Pair<String, String>>, inline: Boolean): String {
        val duplicate = hasDuplicateKeys(entries.map { it.first })
        if (inline) {
            return if (duplicate) {
                entries.joinToString(prefix = "[", postfix = "]") { (name, value) ->
                    "(${quoteString(name)}, ${quoteString(value)})"
                }
            } else {
                entries.joinToString(prefix = "{", postfix = "}") { (name, value) ->
                    "${quoteString(name)}: ${quoteString(value)}"
                }
            }
        }
        return if (duplicate) {
            buildString {
                append("[\n")
                entries.forEachIndexed { index, (name, value) ->
                    append("    (")
                    append(quoteString(name))
                    append(", ")
                    append(quoteString(value))
                    append(")")
                    if (index < entries.size - 1) {
                        append(",")
                    }
                    append("\n")
                }
                append("]")
            }
        } else {
            buildString {
                append("{\n")
                entries.forEachIndexed { index, (name, value) ->
                    append("    ")
                    append(quoteString(name))
                    append(": ")
                    append(quoteString(value))
                    if (index < entries.size - 1) {
                        append(",")
                    }
                    append("\n")
                }
                append("}")
            }
        }
    }

    fun hasDuplicateKeys(names: List<String>): Boolean {
        val seen = HashSet<String>()
        for (name in names) {
            if (!seen.add(name)) {
                return true
            }
        }
        return false
    }

    fun indentBody(code: String): String {
        var openDelimiter: String? = null
        return code.lineSequence().map { line ->
            val indented = if (line.isNotEmpty() && openDelimiter == null) "    $line" else line
            openDelimiter = nextMultilineState(line, openDelimiter)
            indented
        }.joinToString("\n")
    }

    private fun usesOnlyCrLf(input: String): Boolean {
        if ("\r\n" !in input) {
            return false
        }
        val rest = input.replace("\r\n", "")
        return '\r' !in rest && '\n' !in rest
    }

    private fun quoteLiteral(input: String, bytes: Boolean): String {
        val prefix = if (bytes) "b" else ""
        if ('\n' !in input) {
            val quote = if ('"' in input && '\'' !in input) "'" else "\""
            return "$prefix$quote${escape(input, delimiter = quote)}$quote"
        }
        val crlf = usesOnlyCrLf(input)
        val content = if (crlf) input.replace("\r\n", "\n") else input
        val delimiter = when {
            '"' in content && '\'' !in content -> "'''"
            "\"\"\"" in content && "'''" !in content -> "'''"
            else -> "\"\"\""
        }
        val quoted = "$prefix$delimiter${escape(content, multiline = true, delimiter = delimiter)}$delimiter"
        if (!crlf) {
            return quoted
        }
        return if (bytes) "$quoted.replace(b'\\n', b'\\r\\n')" else "$quoted.replace('\\n', '\\r\\n')"
    }

    private fun escape(input: String, multiline: Boolean = false, delimiter: String = "\""): String {
        val escaped = buildString(input.length) {
            for (ch in input) {
                append(escapeChar(ch, multiline, delimiter))
            }
        }
        val withDelimiter = if (multiline && delimiter.length == 3) {
            escaped.replace(delimiter, "\\$delimiter")
        } else {
            escaped
        }
        if (!multiline || delimiter.isEmpty() || !withDelimiter.endsWith(delimiter[0])) {
            return withDelimiter
        }
        val quote = delimiter[0]
        val trailing = withDelimiter.takeLastWhile { it == quote }
        return withDelimiter.dropLast(trailing.length) + "\\$quote".repeat(trailing.length)
    }

    private fun escapeChar(ch: Char, multiline: Boolean, delimiter: String): String {
        val quote = delimiter[0]
        return when (ch) {
            '\n' -> if (multiline) "\n" else "\\n"
            '\r' -> "\\r"
            '\t' -> "\\t"
            '\b' -> "\\b"
            '\u000C' -> "\\f"
            '\\' -> "\\\\"
            '"' -> if (multiline || quote == '\'') "\"" else "\\\""
            '\'' -> if (multiline) "'" else "\\'"
            in '\u0020'..'\u007E' -> ch.toString()
            else -> {
                val code = ch.code
                when {
                    code <= 0xFF -> "\\x%02X".format(code)
                    code <= 0xFFFF -> "\\u%04X".format(code)
                    else -> "\\U%08X".format(code)
                }
            }
        }
    }

    private fun isEscaped(line: String, index: Int): Boolean {
        return line.take(index).takeLastWhile { it == '\\' }.length % 2 == 1
    }

    private fun indexOfUnescaped(line: String, token: String, start: Int): Int {
        var i = start
        while (true) {
            val index = line.indexOf(token, i)
            if (index < 0 || !isEscaped(line, index)) {
                return index
            }
            i = index + 1
        }
    }

    private fun nextMultilineState(line: String, openDelimiter: String?): String? {
        var delimiter = openDelimiter
        var i = 0
        while (i <= line.length - 3) {
            if (delimiter == null) {
                val next = listOf("\"\"\"", "'''")
                    .map { it to indexOfUnescaped(line, it, i) }
                    .filter { it.second >= 0 }
                    .minByOrNull { it.second }
                    ?: break
                delimiter = next.first
                i = next.second + 3
            } else {
                val index = indexOfUnescaped(line, delimiter, i)
                if (index < 0) {
                    break
                }
                delimiter = null
                i = index + 3
            }
        }
        return delimiter
    }

    private fun isUtf8Text(bytes: ByteArray): Boolean {
        if (bytes.any { it == 0.toByte() }) {
            return false
        }
        val decoded = String(bytes, Charsets.UTF_8)
        return decoded.toByteArray(Charsets.UTF_8).contentEquals(bytes)
    }

    private fun pythonNumber(node: JsonNode): String {
        val text = node.asText()
        return when (text) {
            "Infinity" -> "float('inf')"
            "-Infinity" -> "float('-inf')"
            "NaN" -> "float('nan')"
            else -> {
                val value = node.doubleValue()
                when {
                    value.isInfinite() && value > 0 -> "float('inf')"
                    value.isInfinite() && value < 0 -> "float('-inf')"
                    value.isNaN() -> "float('nan')"
                    else -> text
                }
            }
        }
    }

    private fun toPythonLiteral(node: JsonNode, indent: Int = 0): String {
        val pad = "    ".repeat(indent)
        val inner = "    ".repeat(indent + 1)
        return when {
            node.isNull -> "None"
            node.isBoolean -> if (node.booleanValue()) "True" else "False"
            node.isNumber -> pythonNumber(node)
            node.isTextual -> quoteString(node.textValue())
            node.isBinary -> escapeBytes(node.binaryValue())
            node.isArray -> {
                if (node.isEmpty) {
                    "[]"
                } else {
                    buildString {
                        append("[\n")
                        node.forEachIndexed { index, child ->
                            append(inner)
                            append(toPythonLiteral(child, indent + 1))
                            if (index < node.size() - 1) {
                                append(",")
                            }
                            append("\n")
                        }
                        append(pad)
                        append("]")
                    }
                }
            }
            node.isObject -> {
                if (node.isEmpty) {
                    "{}"
                } else {
                    val entries = node.properties().toList()
                    buildString {
                        append("{\n")
                        entries.forEachIndexed { index, entry ->
                            append(inner)
                            append(quoteString(entry.key))
                            append(": ")
                            append(toPythonLiteral(entry.value, indent + 1))
                            if (index < entries.size - 1) {
                                append(",")
                            }
                            append("\n")
                        }
                        append(pad)
                        append("}")
                    }
                }
            }
            else -> quoteString(node.asText())
        }
    }
}
