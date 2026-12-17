package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.core.ByteArray as BurpByteArray
import burp.api.montoya.core.Range
import burp.api.montoya.http.message.ContentType
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.MimeType
import burp.api.montoya.http.message.params.HttpParameterType
import burp.api.montoya.http.message.params.ParsedHttpParameter
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import io.mockk.every
import io.mockk.mockk

fun header(name: String, value: String): HttpHeader {
    val header = mockk<HttpHeader>()
    every { header.name() } returns name
    every { header.value() } returns value
    return header
}

fun param(
    name: String,
    value: String?,
    nameStart: Int = 0,
    valueStart: Int = 0,
    valueEnd: Int = 0,
): ParsedHttpParameter {
    val parameter = mockk<ParsedHttpParameter>()
    every { parameter.name() } returns name
    every { parameter.value() } returns value

    val nameRange = mockk<Range>()
    every { nameRange.startIndexInclusive() } returns nameStart
    every { parameter.nameOffsets() } returns nameRange

    val valueRange = mockk<Range>()
    every { valueRange.startIndexInclusive() } returns valueStart
    every { valueRange.endIndexExclusive() } returns valueEnd
    every { parameter.valueOffsets() } returns valueRange

    return parameter
}

fun requestResponse(
    method: String = "GET",
    path: String = "/",
    url: String = "https://example.com$path",
    contentType: ContentType = ContentType.NONE,
    headers: List<Pair<String, String>> = emptyList(),
    urlParams: List<Pair<String, String>> = emptyList(),
    bodyParams: List<Pair<String, String>> = emptyList(),
    multipartAttributes: List<Pair<String, String?>> = emptyList(),
    parsedBodyParams: List<ParsedHttpParameter>? = null,
    body: String = "",
    bodyBytes: ByteArray = body.toByteArray(),
    rawBytes: ByteArray = ("$method /${url.substringAfter("://").substringAfter('/', "")} HTTP/1.1\r\n" +
        headers.joinToString("") { "${it.first}: ${it.second}\r\n" } + "\r\n").toByteArray() + bodyBytes,
    responseMimeType: MimeType? = null,
): HttpRequestResponse {
    val request = mockk<HttpRequest>()
    every { request.method() } returns method
    every { request.pathWithoutQuery() } returns path
    every { request.url() } returns url
    every { request.contentType() } returns contentType
    every { request.bodyToString() } returns body
    every { request.bodyOffset() } returns rawBytes.size - bodyBytes.size
    every { request.headers() } returns headers.map { header(it.first, it.second) }
    every { request.parameters(HttpParameterType.URL) } returns urlParams.map { param(it.first, it.second) }
    every { request.parameters(HttpParameterType.BODY) } returns
        (parsedBodyParams ?: bodyParams.map { param(it.first, it.second) })
    every { request.parameters(HttpParameterType.MULTIPART_ATTRIBUTE) } returns
        multipartAttributes.map { param(it.first, it.second) }

    val burpBody = mockk<BurpByteArray>()
    every { burpBody.bytes } returns bodyBytes
    every { request.body() } returns burpBody

    val burpBytes = mockk<BurpByteArray>()
    every { burpBytes.bytes } returns rawBytes
    every { request.toByteArray() } returns burpBytes

    val requestResponse = mockk<HttpRequestResponse>()
    every { requestResponse.request() } returns request
    if (responseMimeType == null) {
        every { requestResponse.response() } returns null
    } else {
        val response = mockk<HttpResponse>()
        every { response.mimeType() } returns responseMimeType
        every { requestResponse.response() } returns response
    }
    return requestResponse
}

fun selectionRange(start: Int, end: Int): Range {
    val range = mockk<Range>()
    every { range.startIndexInclusive() } returns start
    every { range.endIndexExclusive() } returns end
    return range
}

fun selectionOf(request: HttpRequestResponse, text: String, occurrence: Int = 0): Range =
    selectionOf(request, text.toByteArray(), occurrence)

fun selectionOf(request: HttpRequestResponse, bytes: ByteArray, occurrence: Int = 0): Range {
    val raw = request.request().toByteArray().bytes.toString(Charsets.ISO_8859_1)
    val text = bytes.toString(Charsets.ISO_8859_1)
    var start = -1
    repeat(occurrence + 1) {
        start = raw.indexOf(text, start + 1)
        require(start >= 0) { "Selection not found in the raw request" }
    }
    return selectionRange(start, start + bytes.size)
}

fun indented(functionName: String, code: String): String {
    return "def $functionName():\n" + code.trimIndent().lines().joinToString("\n") { line ->
        if (line.isEmpty()) line else "    $line"
    } + "\n"
}

class MultipartPart(
    val name: String,
    val value: ByteArray,
    val filename: String? = null,
    val contentType: String? = null,
    val extraDisposition: String? = null,
) {
    constructor(
        name: String,
        value: String,
        filename: String? = null,
        contentType: String? = null,
        extraDisposition: String? = null,
    ) : this(name, value.toByteArray(Charsets.ISO_8859_1), filename, contentType, extraDisposition)
}

class BuiltMultipart(
    val bytes: ByteArray,
    val bodyParams: List<ParsedHttpParameter>,
    val attributes: List<Pair<String, String>>,
)

fun buildMultipart(vararg parts: MultipartPart): BuiltMultipart {
    val out = ArrayList<Byte>()
    fun append(text: String) {
        out.addAll(text.toByteArray(Charsets.ISO_8859_1).toList())
    }

    val bodyParams = mutableListOf<ParsedHttpParameter>()
    val attributes = mutableListOf<Pair<String, String>>()

    for (part in parts) {
        append("------B\r\nContent-Disposition: form-data; name=\"")
        val nameStart = out.size
        append(part.name)
        append("\"")
        if (part.filename != null) {
            append("; filename=\"${part.filename}\"")
            attributes.add(part.name to part.filename)
        }
        if (part.extraDisposition != null) {
            append(part.extraDisposition)
        }
        append("\r\n")
        if (part.contentType != null) {
            append("Content-Type: ${part.contentType}\r\n")
        }
        append("\r\n")
        val valueStart = out.size
        out.addAll(part.value.toList())
        val valueEnd = out.size
        append("\r\n")
        bodyParams.add(
            param(
                name = part.name,
                value = String(part.value, Charsets.ISO_8859_1),
                nameStart = nameStart,
                valueStart = valueStart,
                valueEnd = valueEnd,
            )
        )
    }
    append("------B--\r\n")
    return BuiltMultipart(out.toByteArray(), bodyParams, attributes)
}
