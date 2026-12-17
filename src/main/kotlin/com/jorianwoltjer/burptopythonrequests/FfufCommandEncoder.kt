package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.core.Range
import burp.api.montoya.http.message.ContentType
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.requests.HttpRequest
import com.jorianwoltjer.burptopythonrequests.PythonRequestsConverter.Companion.IGNORED_HEADERS
import com.jorianwoltjer.burptopythonrequests.ShellLiteral.quote

class FfufCommandEncoder {
    companion object {
        private val KEPT_IGNORED_HEADERS = setOf("authorization", "content-type")

        fun encode(requestResponse: HttpRequestResponse, selectionOffsets: Range? = null): String {
            return encode(requestResponse.request(), selectionOffsets)
        }

        fun encode(request: HttpRequest, selectionOffsets: Range? = null): String {
            val selection = FfufSelection(request, selectionOffsets)
            var url = selection.url(targetUrl(request))
            val body = selection.body(requestBody(request))
            val method = request.method()
            val args = mutableListOf<String>()

            // ffuf turns even an explicit -X GET into POST when -d is present.
            // NUL bytes cannot be passed in argv either. A request stream handles both.
            val rawRequest = body.contains(0.toByte()) || (method == "GET" && body.isNotEmpty())
            if (rawRequest) {
                val requestLine = "${selection.method(method)} / HTTP/1.1\r\n\r\n".toByteArray()
                // ffuf removes one trailing newline when reading a request file.
                args += "-request"
                args += "<(${ShellLiteral.printBytes(requestLine + body + "\r\n".toByteArray())})"
            } else if (method != if (body.isNotEmpty()) "POST" else "GET") {
                args += "-X"
                args += quote(selection.method(method))
            }
            for (header in outputHeaders(request, body.isNotEmpty(), selection)) {
                args += "-H"
                args += quote(header)
            }
            val cookies = cookies(request, selection).joinToString("; ")
            if (cookies.isNotEmpty()) {
                args += "-b"
                args += quote(cookies)
            }
            if (body.isNotEmpty() && !rawRequest) {
                args += "-d"
                args += quote(body)
            }
            if (!selection.replaced) {
                url = url.substringBefore('#') + "#FUZZ"
            }
            args += listOf("-w", "<(seq 1 10)")
            if (selection.replaced) {
                args += "-ac"
            }
            return (listOf("ffuf", "-c", "-u", quote(url)) + args).joinToString(" ")
        }

        private fun targetUrl(request: HttpRequest): String {
            val url = request.url()
            if ('?' in url) {
                return url
            }
            val params = request.parameters(HttpParameterType.URL)
            if (params.isEmpty()) {
                return url
            }
            return params.joinToString("&", prefix = "$url?") { param ->
                val value = param.value()
                if (value == null) param.name() else "${param.name()}=$value"
            }
        }

        private fun requestBody(request: HttpRequest): ByteArray {
            val bytes = request.body().bytes
            if (bytes.isNotEmpty()) {
                return bytes
            }
            if (!isUrlEncoded(request)) {
                return bytes
            }
            val data = request.parameters(HttpParameterType.BODY)
            if (data.isEmpty()) {
                return bytes
            }
            return data.joinToString("&") { "${it.name()}=${it.value().orEmpty()}" }
                .toByteArray(Charsets.UTF_8)
        }

        private fun cookies(request: HttpRequest, selection: FfufSelection): List<String> {
            return request.headers()
                .mapIndexedNotNull { index, header ->
                    if (header.name().equals("cookie", ignoreCase = true) && !selection.cookieAsHeader(index, header)) {
                        selection.cookie(index, header)
                    } else null
                }
                .filter { it.isNotEmpty() }
        }

        private fun outputHeaders(request: HttpRequest, hasBody: Boolean, selection: FfufSelection): List<String> {
            val headers = request.headers()
                .mapIndexedNotNull { index, header ->
                    val name = header.name().lowercase()
                    val keep = when {
                        name == "cookie" -> selection.cookieAsHeader(index, header)
                        selection.headerSelected(index, header) -> true
                        name == "host" -> !header.value().equals(request.url().substringAfter("://")
                            .substringBefore('/').substringBefore('?').substringBefore('#'), ignoreCase = true)
                        else -> !IGNORED_HEADERS.contains(name) || name in KEPT_IGNORED_HEADERS
                    }
                    if (keep) selection.header(index, header) else null
                }
                .toMutableList()
            if (hasBody && request.headers().none { it.name().equals("content-type", ignoreCase = true) }) {
                inferredContentType(request)?.let { headers.add(0, "Content-Type: $it") }
            }
            return headers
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
                request.contentType().equals(ContentType.URL_ENCODED) -> "application/x-www-form-urlencoded"
                else -> null
            }
        }
    }
}
