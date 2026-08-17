package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.params.ParsedHttpParameter
import burp.api.montoya.http.message.requests.HttpRequest
import io.ktor.http.ContentDisposition
import java.nio.charset.Charset

class MultipartParser {
    data class Field(val name: String, val value: String)

    data class File(
        val name: String,
        val filename: String,
        val content: ByteArray,
        val contentType: String?,
    )

    data class Result(val fields: List<Field>, val files: List<File>)

    companion object {
        fun parse(request: HttpRequest): Result {
            val bodyParams = request.parameters(HttpParameterType.BODY)
            if (bodyParams.isEmpty()) {
                return Result(emptyList(), emptyList())
            }

            val fileNames = request.parameters(HttpParameterType.MULTIPART_ATTRIBUTE)
                .associate { it.name() to it.value() }
            val requestBytes = request.toByteArray().getBytes()

            val fields = bodyParams
                .filter { !isFilePart(it, fileNames, requestBytes) }
                .map { Field(it.name(), it.value()) }
            val files = bodyParams
                .filter { isFilePart(it, fileNames, requestBytes) }
                .map { toFile(it, fileNames, requestBytes) }

            return Result(fields, files)
        }

        private fun toFile(param: ParsedHttpParameter, fileNames: Map<String, String?>, requestBytes: ByteArray): File {
            val nameStart = param.nameOffsets().startIndexInclusive()
            val valueStart = param.valueOffsets().startIndexInclusive()
            val valueEnd = param.valueOffsets().endIndexExclusive()
            val headers = parseHeaders(partHeaderSection(requestBytes, nameStart, valueStart))
            return File(
                name = param.name(),
                filename = filenameFromHeaders(headers) ?: fileNames[param.name()] ?: "file",
                content = requestBytes.copyOfRange(valueStart, valueEnd),
                contentType = contentTypeFromHeaders(headers),
            )
        }

        private fun partHeaderSection(requestBytes: ByteArray, nameStart: Int, valueStart: Int): String {
            var headerStart = 0
            var i = minOf(nameStart, valueStart)
            while (i > 0) {
                i--
                if (requestBytes[i] != '\n'.code.toByte()) {
                    continue
                }
                val lineStart = i + 1
                if (!startsWithDashDash(requestBytes, lineStart)) {
                    continue
                }
                var lineEnd = lineStart
                while (lineEnd < valueStart && requestBytes[lineEnd] != '\n'.code.toByte()) {
                    lineEnd++
                }
                headerStart = lineEnd + 1
                break
            }
            val end = valueStart.coerceIn(headerStart, requestBytes.size)
            return String(requestBytes, headerStart, end - headerStart, Charsets.ISO_8859_1)
        }

        private fun startsWithDashDash(bytes: ByteArray, index: Int): Boolean {
            return index + 1 < bytes.size &&
                bytes[index] == '-'.code.toByte() &&
                bytes[index + 1] == '-'.code.toByte()
        }

        private fun parseHeaders(section: String): Map<String, String> {
            val headers = linkedMapOf<String, String>()
            for (rawLine in section.splitToSequence("\n")) {
                val line = rawLine.trimEnd('\r')
                if (line.isBlank()) {
                    continue
                }
                val colon = line.indexOf(':')
                if (colon <= 0) {
                    continue
                }
                headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
            }
            return headers
        }

        private fun parseDisposition(headers: Map<String, String>): ContentDisposition? {
            val value = headers["content-disposition"] ?: return null
            return try {
                ContentDisposition.parse(value)
            } catch (_: Exception) {
                null
            }
        }

        private fun filenameFromHeaders(headers: Map<String, String>): String? {
            val disposition = parseDisposition(headers) ?: return null
            val encoded = disposition.parameter(ContentDisposition.Parameters.FileNameAsterisk)
                ?: disposition.parameter("filename*")
            if (!encoded.isNullOrBlank()) {
                return decodeRfc5987(encoded.trim().trim('"')) ?: encoded.trim().trim('"')
            }
            val filename = disposition.parameter(ContentDisposition.Parameters.FileName)
                ?: disposition.parameter("filename")
            return filename?.trim()?.takeIf { it.isNotEmpty() }
        }

        private fun contentTypeFromHeaders(headers: Map<String, String>): String? {
            return headers["content-type"]
                ?.substringBefore(';')
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
        }

        private fun decodeRfc5987(value: String): String? {
            val firstQuote = value.indexOf('\'')
            val secondQuote = value.indexOf('\'', firstQuote + 1)
            if (firstQuote <= 0 || secondQuote < 0) {
                return null
            }
            val charset = try {
                Charset.forName(value.substring(0, firstQuote).trim())
            } catch (_: Exception) {
                Charsets.UTF_8
            }
            return percentDecode(value.substring(secondQuote + 1), charset)
        }

        private fun percentDecode(encoded: String, charset: Charset): String {
            val out = java.io.ByteArrayOutputStream(encoded.length)
            var i = 0
            while (i < encoded.length) {
                val ch = encoded[i]
                if (ch == '%' && i + 2 < encoded.length) {
                    val decoded = encoded.substring(i + 1, i + 3).toIntOrNull(16)
                    if (decoded != null) {
                        out.write(decoded)
                        i += 3
                        continue
                    }
                }
                out.write(ch.code)
                i++
            }
            return String(out.toByteArray(), charset)
        }

        private fun isFilePart(
            param: ParsedHttpParameter,
            fileNames: Map<String, String?>,
            requestBytes: ByteArray,
        ): Boolean {
            if (fileNames.containsKey(param.name())) {
                return true
            }
            val headers = parseHeaders(
                partHeaderSection(
                    requestBytes,
                    param.nameOffsets().startIndexInclusive(),
                    param.valueOffsets().startIndexInclusive(),
                )
            )
            return filenameFromHeaders(headers) != null
        }
    }
}
