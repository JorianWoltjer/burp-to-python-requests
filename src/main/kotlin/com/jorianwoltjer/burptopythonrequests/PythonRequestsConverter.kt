package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.http.message.ContentType
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import com.fasterxml.jackson.core.JacksonException
import com.jorianwoltjer.burptopythonrequests.PythonLiteral.escapeBytes
import com.jorianwoltjer.burptopythonrequests.PythonLiteral.formatStringMapping
import com.jorianwoltjer.burptopythonrequests.PythonLiteral.hasDuplicateKeys
import com.jorianwoltjer.burptopythonrequests.PythonLiteral.indentBody
import com.jorianwoltjer.burptopythonrequests.PythonLiteral.quoteBody
import com.jorianwoltjer.burptopythonrequests.PythonLiteral.quoteString
import com.jorianwoltjer.burptopythonrequests.PythonLiteral.toPythonLiteral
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
                            val literal = toPythonLiteral(body)
                            code.append("data = ")
                            code.append(literal)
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
