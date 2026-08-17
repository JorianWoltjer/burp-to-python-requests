package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.http.message.ContentType
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import com.fasterxml.jackson.core.JacksonException
import com.fasterxml.jackson.core.JsonParser
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import java.net.URLDecoder


class PythonRequestsConverter {
    companion object {
        val IGNORED_HEADERS = arrayOf(
            "host",
            "content-length",
            "user-agent",
            "accept",
            "accept-encoding",
            "connection",
            "upgrade-insecure-requests",
            "content-type",
            "accept-language",
            "referer",
            "cookie",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "sec-fetch-dest",
            "sec-fetch-mode",
            "sec-fetch-site",
            "sec-fetch-user",
            "sec-fetch-storage-access",
            "priority",
            "if-modified-since",
            "if-none-match",
            "cache-control",
            "authorization",
            "cookie",
            "origin",
            "pragma"
        )

        private val SESSION_METHODS = setOf("get", "options", "head", "post", "put", "patch", "delete")
        private val OBJECT_MAPPER = ObjectMapper().enable(JsonParser.Feature.ALLOW_NON_NUMERIC_NUMBERS)
        private val FILE_EXTENSION = Regex("""\.\w+$""")
        private val NON_ALNUM = Regex("""[^a-zA-Z0-9_]""")
        private val MULTI_UNDERSCORE = Regex("_+")

        fun pathToFunctionName(method: String, path: String): String {
            var name = path.substringBefore('?')
            name = name.replace(FILE_EXTENSION, "")
            name = name.replace(NON_ALNUM, "_")
            name = name.replace(MULTI_UNDERSCORE, "_")
            name = name.trim('_').lowercase()
            if (name.isEmpty()) {
                name = "index"
            }
            if (name[0].isDigit()) {
                name = "request_$name"
            }
            return "${method.lowercase()}_$name"
        }

        private fun urlDecode(input: String): String {
            return try {
                URLDecoder.decode(input, Charsets.UTF_8)
            } catch (_: IllegalArgumentException) {
                input
            }
        }

        private fun usesOnlyCrLf(input: String): Boolean {
            if ("\r\n" !in input) {
                return false
            }
            val rest = input.replace("\r\n", "")
            return '\r' !in rest && '\n' !in rest
        }

        private fun quoteString(input: String): String = quoteLiteral(input, bytes = false)

        private fun escapeBytes(input: ByteArray): String =
            quoteLiteral(input.toString(Charsets.ISO_8859_1), bytes = true)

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

        private fun indentBody(code: String): String {
            var openDelimiter: String? = null
            return code.lineSequence().map { line ->
                val indented = if (line.isNotEmpty() && openDelimiter == null) "    $line" else line
                openDelimiter = nextMultilineState(line, openDelimiter)
                indented
            }.joinToString("\n")
        }

        private fun hasDuplicateKeys(names: List<String>): Boolean {
            val seen = HashSet<String>()
            for (name in names) {
                if (!seen.add(name)) {
                    return true
                }
            }
            return false
        }

        private fun isUtf8Text(bytes: ByteArray): Boolean {
            if (bytes.any { it == 0.toByte() }) {
                return false
            }
            val decoded = String(bytes, Charsets.UTF_8)
            return decoded.toByteArray(Charsets.UTF_8).contentEquals(bytes)
        }

        private fun quoteBody(bytes: ByteArray): String {
            return if (isUtf8Text(bytes)) quoteString(String(bytes, Charsets.UTF_8)) else escapeBytes(bytes)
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

        private fun formatStringMapping(entries: List<Pair<String, String>>, inline: Boolean): String {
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

        private fun appendStringDict(code: StringBuilder, fields: List<MultipartParser.Field>) {
            code.append("data = ")
            code.append(formatStringMapping(fields.map { it.name to it.value }, inline = false))
            code.append("\n")
        }

        private fun appendFileValue(code: StringBuilder, file: FilePart) {
            code.append("(")
            if (file.filename == null) {
                code.append("None")
            } else {
                code.append(quoteString(file.filename))
            }
            code.append(", ")
            if (file.textValue != null) {
                code.append(quoteString(file.textValue))
            } else {
                code.append(escapeBytes(file.content))
            }
            if (!file.contentType.isNullOrBlank()) {
                code.append(", ")
                code.append(quoteString(file.contentType))
            }
            code.append(")")
        }

        private fun appendFiles(code: StringBuilder, files: List<FilePart>) {
            val duplicate = hasDuplicateKeys(files.map { it.name })
            code.append("files = ")
            if (duplicate) {
                code.append("[\n")
                files.forEachIndexed { index, file ->
                    code.append("    (")
                    code.append(quoteString(file.name))
                    code.append(", ")
                    appendFileValue(code, file)
                    code.append(")")
                    if (index < files.size - 1) {
                        code.append(",")
                    }
                    code.append("\n")
                }
                code.append("]\n")
            } else {
                code.append("{\n")
                files.forEachIndexed { index, file ->
                    code.append("    ")
                    code.append(quoteString(file.name))
                    code.append(": ")
                    appendFileValue(code, file)
                    if (index < files.size - 1) {
                        code.append(",")
                    }
                    code.append("\n")
                }
                code.append("}\n")
            }
        }

        private fun fieldParts(fields: List<MultipartParser.Field>): List<FilePart> {
            return fields.map { field ->
                FilePart(name = field.name, filename = null, textValue = field.value)
            }
        }

        private fun fileParts(files: List<MultipartParser.File>): List<FilePart> {
            return files.map { file ->
                FilePart(
                    name = file.name,
                    filename = file.filename,
                    content = file.content,
                    contentType = file.contentType,
                )
            }
        }

        private fun appendRawData(code: StringBuilder, request: HttpRequest): Boolean {
            val bytes = request.body().bytes
            if (bytes.isEmpty()) {
                return false
            }
            code.append("data = ")
            code.append(quoteBody(bytes))
            code.append("\n")
            return true
        }

        private fun headerMediaType(request: HttpRequest): String? {
            return request.headers()
                .firstOrNull { it.name().equals("content-type", ignoreCase = true) }
                ?.value()
                ?.substringBefore(';')
                ?.trim()
                ?.lowercase()
                ?.takeIf { it.isNotEmpty() }
        }

        private fun isMultipart(request: HttpRequest): Boolean {
            val media = headerMediaType(request)
            return media?.startsWith("multipart/") == true ||
                (media == null && request.contentType().equals(ContentType.MULTIPART))
        }

        private fun isJson(request: HttpRequest): Boolean {
            val media = headerMediaType(request)
            return media == "application/json" ||
                media?.endsWith("+json") == true ||
                (media == null && request.contentType().equals(ContentType.JSON))
        }

        private fun isUrlEncoded(request: HttpRequest): Boolean {
            val media = headerMediaType(request)
            return media == "application/x-www-form-urlencoded" ||
                (media == null && request.contentType().equals(ContentType.URL_ENCODED))
        }

        private fun inferredContentType(request: HttpRequest): String? {
            return when {
                request.contentType().equals(ContentType.XML) -> "application/xml"
                request.contentType().equals(ContentType.JSON) -> "application/json"
                request.contentType().equals(ContentType.AMF) -> "application/x-amf"
                else -> null
            }
        }

        private fun outputHeaders(
            request: HttpRequest,
            includeContentType: Boolean,
        ): List<Pair<String, String>> {
            val headers = request.headers()
                .filter {
                    val name = it.name().lowercase()
                    !IGNORED_HEADERS.contains(name) || (includeContentType && name == "content-type")
                }
                .map { it.name() to it.value() }
                .toMutableList()
            if (includeContentType && headers.none { it.first.equals("content-type", ignoreCase = true) }) {
                inferredContentType(request)?.let { headers.add(0, "Content-Type" to it) }
            }
            return headers
        }

        private fun appendRequestCall(code: StringBuilder, method: String, path: String) {
            val lower = method.lowercase()
            if (lower in SESSION_METHODS) {
                code.append("r = s.")
                code.append(lower)
                code.append("(HOST + ")
                code.append(quoteString(path))
            } else {
                code.append("r = s.request(")
                code.append(quoteString(method))
                code.append(", HOST + ")
                code.append(quoteString(path))
            }
        }

        fun convert(requestResponse: HttpRequestResponse): String {
            val request = requestResponse.request()
            val response = requestResponse.response()

            val code = StringBuilder()

            var hasData = false
            var hasFiles = false
            var hasJson = false
            var includeContentType = false

            when {
                isMultipart(request) -> {
                    val multipart = MultipartParser.parse(request)
                    val parts = fieldParts(multipart.fields) + fileParts(multipart.files)
                    if (parts.isNotEmpty()) {
                        appendFiles(code, parts)
                        hasFiles = true
                    }
                }
                isJson(request) -> {
                    val body = request.bodyToString()
                    if (body.isNotBlank()) {
                        try {
                            val jsonObject = OBJECT_MAPPER.readTree(body)
                            code.append("data = ")
                            code.append(toPythonLiteral(jsonObject))
                            code.append("\n")
                            hasJson = true
                        } catch (_: JacksonException) {
                            hasData = appendRawData(code, request)
                            includeContentType = hasData
                        }
                    }
                }
                isUrlEncoded(request) -> {
                    val data = request.parameters(HttpParameterType.BODY)
                    if (data.isNotEmpty()) {
                        appendStringDict(code, data.map {
                            MultipartParser.Field(urlDecode(it.name()), urlDecode(it.value()))
                        })
                        hasData = true
                    } else {
                        hasData = appendRawData(code, request)
                        includeContentType = hasData
                    }
                }
                else -> {
                    hasData = appendRawData(code, request)
                    includeContentType = hasData
                }
            }

            val headers = outputHeaders(request, includeContentType)
            if (headers.isNotEmpty()) {
                code.append("headers = {\n")
                headers.forEachIndexed { index, header ->
                    code.append("    ")
                    code.append(quoteString(header.first))
                    code.append(": ")
                    code.append(quoteString(header.second))
                    if (index < headers.size - 1) {
                        code.append(",\n")
                    }
                }
                code.append("\n}\n")
            }

            appendRequestCall(code, request.method(), request.pathWithoutQuery())

            val params = request.parameters(HttpParameterType.URL).map {
                urlDecode(it.name()) to urlDecode(it.value())
            }
            if (params.isNotEmpty()) {
                code.append(", params=")
                code.append(formatStringMapping(params, inline = true))
            }
            if (hasData) {
                code.append(", data=data")
            } else if (hasJson) {
                code.append(", json=data")
            }
            if (hasFiles) {
                code.append(", files=files")
            }
            if (headers.isNotEmpty()) {
                code.append(", headers=headers")
            }

            code.append(")\n")
            code.append("assert r.ok, f\"{r.status_code}: {r.text}\"\n\n")
            if (response != null && response.mimeType().equals(MimeType.JSON)) {
                code.append("return r.json()\n")
            } else {
                code.append("return r.text\n")
            }

            val functionName = pathToFunctionName(request.method(), request.pathWithoutQuery())
            return "def $functionName():\n${indentBody(code.toString())}"
        }

        private data class FilePart(
            val name: String,
            val filename: String?,
            val content: ByteArray = ByteArray(0),
            val contentType: String? = null,
            val textValue: String? = null,
        )
    }
}
