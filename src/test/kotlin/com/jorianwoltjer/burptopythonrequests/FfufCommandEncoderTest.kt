package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.http.message.ContentType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class FfufCommandEncoderTest {
    @Test
    fun `get request without selection uses a fragment placeholder without calibration`() {
        val actual = FfufCommandEncoder.encode(requestResponse())

        assertEquals("ffuf -c -u 'https://example.com/#FUZZ' -w <(seq 1 10)", actual)
    }

    @Test
    fun `existing FUZZ text does not enable calibration without a selection`() {
        val request = requestResponse(path = "/FUZZ")

        assertEquals(
            "ffuf -c -u 'https://example.com/FUZZ#FUZZ' -w <(seq 1 10)",
            FfufCommandEncoder.encode(request),
        )
        assertEquals(
            "ffuf -c -u 'https://example.com/FUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "FUZZ")),
        )
    }

    @Test
    fun `url parameters are appended to the target url`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                path = "/search",
                url = "https://example.com/search",
                urlParams = listOf("q" to "hello%20world", "page" to "2", "broken" to "%"),
            )
        )

        assertEquals("ffuf -c -u 'https://example.com/search?q=hello%20world&page=2&broken=%#FUZZ' -w <(seq 1 10)", actual)
    }

    @Test
    fun `url already containing a query is left unchanged`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                path = "/search",
                url = "https://example.com/search?q=kept",
                urlParams = listOf("q" to "ignored"),
            )
        )

        assertEquals("ffuf -c -u 'https://example.com/search?q=kept#FUZZ' -w <(seq 1 10)", actual)
    }

    @Test
    fun `duplicate url parameters stay in the query string`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                path = "/search",
                url = "https://example.com/search",
                urlParams = listOf("tag" to "python", "tag" to "requests", "user_id" to "12345"),
            )
        )

        assertEquals("ffuf -c -u 'https://example.com/search?tag=python&tag=requests&user_id=12345#FUZZ' -w <(seq 1 10)", actual)
    }

    @Test
    fun `non-get methods set -X`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(method = "PROPFIND", path = "/dav", url = "https://example.com/dav")
        )

        assertEquals("ffuf -c -u 'https://example.com/dav#FUZZ' -X 'PROPFIND' -w <(seq 1 10)", actual)
    }

    @Test
    fun `form body is reconstructed into -d`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                method = "POST",
                path = "/login",
                url = "https://example.com/login",
                contentType = ContentType.URL_ENCODED,
                bodyParams = listOf("user" to "a%2Bb", "pass" to "p%26q"),
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/login#FUZZ' -H 'Content-Type: application/x-www-form-urlencoded' -d 'user=a%2Bb&pass=p%26q' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `raw body is used when present`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                method = "POST",
                path = "/plain",
                url = "https://example.com/plain",
                contentType = ContentType.NONE,
                headers = listOf("Content-Type" to "text/plain"),
                body = "user=a&pass=b",
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/plain#FUZZ' -H 'Content-Type: text/plain' -d 'user=a&pass=b' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `json body is passed as raw data with inferred content type`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                method = "POST",
                path = "/api",
                url = "https://example.com/api",
                contentType = ContentType.JSON,
                body = """{"id":1,"items":[2,3]}""",
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/api#FUZZ' -H 'Content-Type: application/json' -d '{\"id\":1,\"items\":[2,3]}' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `xml bodies keep content type and a string payload`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                method = "POST",
                path = "/soap",
                url = "https://example.com/soap",
                contentType = ContentType.XML,
                headers = listOf("Content-Type" to "application/xml"),
                body = "<root>true</root>",
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/soap#FUZZ' -H 'Content-Type: application/xml' -d '<root>true</root>' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `nul bytes use a request stream instead of an argv string`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                method = "POST",
                path = "/blob",
                url = "https://example.com/blob",
                contentType = ContentType.UNKNOWN,
                headers = listOf("Content-Type" to "application/octet-stream"),
                bodyBytes = byteArrayOf(0x00, 0x01, 0xFF.toByte()),
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/blob#FUZZ' -request <(printf %b 'POST / HTTP/1.1\\r\\n\\r\\n\\x00\\x01\\xff\\r\\n') -H 'Content-Type: application/octet-stream' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `multipart uses the raw body and original content type`() {
        val multipart = buildMultipart(MultipartPart("x", "y"), MultipartPart("note", "hello"))

        val actual = FfufCommandEncoder.encode(
            requestResponse(
                method = "POST",
                path = "/form",
                url = "https://example.com/form",
                contentType = ContentType.MULTIPART,
                headers = listOf("Content-Type" to "multipart/form-data; boundary=----B"),
                parsedBodyParams = multipart.bodyParams,
                bodyBytes = multipart.bytes,
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/form#FUZZ' -H 'Content-Type: multipart/form-data; boundary=----B' -d \$'${escapeExpected(String(multipart.bytes, Charsets.ISO_8859_1))}' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `ignored headers are omitted and cookies use -b`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                headers = listOf(
                    "Host" to "example.com",
                    "Cookie" to "sid=1",
                    "Authorization" to "Bearer secret",
                    "X-Request-Id" to "abc",
                    "X-Custom" to "yes",
                    "Content-Length" to "0",
                    "User-Agent" to "browser",
                    "Accept" to "*/*",
                    "Sec-Fetch-Site" to "same-origin",
                )
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/#FUZZ' -H 'Authorization: Bearer secret' -H 'X-Request-Id: abc' -H 'X-Custom: yes' -b 'sid=1' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `special characters in values use ansi-c quoting`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                path = "/a\"b\\c",
                url = "https://example.com/a\"b\\c",
                headers = listOf("X-Data" to "tab\tquote\"tick'hex\u0001"),
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/a\"b\\c#FUZZ' -H \$'X-Data: tab\\tquote\"tick\\'hex\\x01' -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `get with a body uses a request stream so ffuf does not imply POST`() {
        val actual = FfufCommandEncoder.encode(
            requestResponse(
                method = "GET",
                path = "/odd",
                url = "https://example.com/odd",
                body = "payload",
            )
        )

        assertEquals(
            "ffuf -c -u 'https://example.com/odd#FUZZ' -request <(printf %b 'GET / HTTP/1.1\\r\\n\\r\\npayload\\r\\n') -w <(seq 1 10)",
            actual,
        )
    }

    @Test
    fun `empty post still needs an explicit method`() {
        assertEquals(
            "ffuf -c -u 'https://example.com/#FUZZ' -X 'POST' -w <(seq 1 10)",
            FfufCommandEncoder.encode(requestResponse(method = "POST")),
        )
    }

    @Test
    fun `put with data keeps its method`() {
        assertEquals(
            "ffuf -c -u 'https://example.com/#FUZZ' -X 'PUT' -d 'data' -w <(seq 1 10)",
            FfufCommandEncoder.encode(requestResponse(method = "PUT", body = "data")),
        )
    }

    @Test
    fun `selection in path query method header and cookie is fuzzed`() {
        val cases = listOf(
            requestResponse(path = "/chosen") to "-u 'https://example.com/FUZZ'",
            requestResponse(url = "https://example.com/?q=chosen") to "-u 'https://example.com/?q=FUZZ'",
            requestResponse(method = "chosen") to "-u 'https://example.com/' -X 'FUZZ'",
            requestResponse(headers = listOf("X-Test" to "chosen")) to "-u 'https://example.com/' -H 'X-Test: FUZZ'",
            requestResponse(headers = listOf("X-chosen" to "value")) to "-u 'https://example.com/' -H 'X-FUZZ: value'",
            requestResponse(headers = listOf("Authorization" to "Bearer chosen")) to "-u 'https://example.com/' -H 'Authorization: Bearer FUZZ'",
            requestResponse(headers = listOf("Cookie" to "sid=chosen")) to "-u 'https://example.com/' -b 'sid=FUZZ'",
        )
        for ((request, expected) in cases) {
            assertEquals("ffuf -c $expected -w <(seq 1 10) -ac", FfufCommandEncoder.encode(request, selectionOf(request, "chosen")))
        }
    }

    @Test
    fun `body selections are replaced before shell quoting including unicode and quotes`() {
        val value = "it's café \$(id)"
        val request = requestResponse(method = "POST", body = "prefix\n$value suffix")
        assertEquals(
            "ffuf -c -u 'https://example.com/' -d \$'prefix\\nFUZZ suffix' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, value)),
        )
    }

    @Test
    fun `multiline selections are ignored including cr lf and crlf`() {
        for (newline in listOf("\r", "\n", "\r\n")) {
            for (selected in listOf("first${newline}second", "first$newline", "${newline}second", newline)) {
                val request = requestResponse(
                    method = "POST",
                    headers = listOf("User-Agent" to "first"),
                    body = "first${newline}second",
                )
                assertEquals(FfufCommandEncoder.encode(request), FfufCommandEncoder.encode(request, selectionOf(request, selected)))
            }
        }
    }

    @Test
    fun `selected values retain otherwise ignored headers`() {
        for (name in listOf("User-Agent", "uSeR-aGeNt", "Accept", "Referer", "Origin", "Content-Length")) {
            val request = requestResponse(headers = listOf(name to "prefix chosen suffix", "Accept-Language" to "en-US"))
            assertEquals(
                "ffuf -c -u 'https://example.com/' -H '$name: prefix FUZZ suffix' -w <(seq 1 10) -ac",
                FfufCommandEncoder.encode(request, selectionOf(request, "chosen")),
            )
        }
    }

    @Test
    fun `selection in an ignored header name retains the header`() {
        val request = requestResponse(headers = listOf("User-Agent" to "browser"))
        assertEquals(
            "ffuf -c -u 'https://example.com/' -H 'User-FUZZ: browser' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "Agent")),
        )
    }

    @Test
    fun `selected host header is retained even when it matches the url`() {
        val request = requestResponse(headers = listOf("Host" to "example.com"))
        assertEquals(
            "ffuf -c -u 'https://example.com/' -H 'Host: FUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "example.com")),
        )
    }

    @Test
    fun `binary selections are replaced without decoding the payload`() {
        val request = requestResponse(method = "POST", bodyBytes = byteArrayOf(-1, 0, 1, -2))
        assertEquals(
            "ffuf -c -u 'https://example.com/' -d \$'\\xffFUZZ\\xfe' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, byteArrayOf(0, 1))),
        )
    }

    @Test
    fun `empty invalid and omitted selections fall back without modifying shell syntax`() {
        val request = requestResponse(headers = listOf("User-Agent" to "browser"))
        for (selection in listOf(selectionRange(0, 0), selectionRange(-1, 3), selectionRange(0, 10000),
            selectionOf(request, "GET"), selectionOf(request, "HTTP/1.1"))) {
            assertEquals(
                "ffuf -c -u 'https://example.com/#FUZZ' -w <(seq 1 10)",
                FfufCommandEncoder.encode(request, selection),
            )
        }
    }

    @Test
    fun `only the selected occurrence in a repeated path is replaced`() {
        for (newline in listOf("\r\n", "\n")) {
            val request = requestResponse(
                path = "/test/test",
                headers = listOf("Host" to "example.com"),
                rawBytes = "GET /test/test HTTP/1.1${newline}Host: example.com$newline$newline".toByteArray(),
            )
            for ((occurrence, path) in listOf("/FUZZ/test", "/test/FUZZ").withIndex()) {
                assertEquals(
                    "ffuf -c -u 'https://example.com$path' -w <(seq 1 10) -ac",
                    FfufCommandEncoder.encode(request, selectionOf(request, "test", occurrence)),
                )
            }
        }
    }

    @Test
    fun `only the selected query name or value is replaced`() {
        val request = requestResponse(url = "https://example.com/?test=test&other=test")
        for ((occurrence, query) in listOf("FUZZ=test&other=test", "test=FUZZ&other=test", "test=test&other=FUZZ").withIndex()) {
            assertEquals(
                "ffuf -c -u 'https://example.com/?$query' -w <(seq 1 10) -ac",
                FfufCommandEncoder.encode(request, selectionOf(request, "test", occurrence)),
            )
        }
    }

    @Test
    fun `header selection does not replace other occurrences or retain other ignored headers`() {
        val request = requestResponse(
            method = "POST", path = "/test",
            headers = listOf("User-Agent" to "test test", "Accept" to "test", "X-Test" to "test"),
            body = "test test",
        )
        assertEquals(
            "ffuf -c -u 'https://example.com/test' -H 'User-Agent: test FUZZ' -H 'X-Test: test' -d 'test test' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "test", occurrence = 2)),
        )
    }

    @Test
    fun `path selection does not retain a matching ignored header`() {
        val request = requestResponse(path = "/test", headers = listOf("User-Agent" to "test"))
        assertEquals(
            "ffuf -c -u 'https://example.com/FUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "test")),
        )
    }

    @Test
    fun `repeated cookie values are replaced individually before joining headers`() {
        val request = requestResponse(headers = listOf("Cookie" to "a=test; b=test", "Cookie" to "c=test"))
        for ((occurrence, cookies) in listOf("a=FUZZ; b=test; c=test", "a=test; b=FUZZ; c=test", "a=test; b=test; c=FUZZ").withIndex()) {
            assertEquals(
                "ffuf -c -u 'https://example.com/' -b '$cookies' -w <(seq 1 10) -ac",
                FfufCommandEncoder.encode(request, selectionOf(request, "test", occurrence)),
            )
        }
    }

    @Test
    fun `cookie name selection is represented by a header instead of -b`() {
        val request = requestResponse(headers = listOf("Cookie" to "Cookie=test"))
        assertEquals(
            "ffuf -c -u 'https://example.com/' -H 'FUZZ: Cookie=test' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "Cookie")),
        )
    }

    @Test
    fun `repeated body values use byte offsets after unicode headers and body text`() {
        val request = requestResponse(
            method = "POST", path = "/test",
            headers = listOf("X-Name" to "café", "User-Agent" to "test"), body = "é test test",
        )
        assertEquals(
            "ffuf -c -u 'https://example.com/test' -H 'X-Name: café' -d 'é test FUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "test", occurrence = 3)),
        )
    }

    @Test
    fun `repeated binary body values use exact offsets`() {
        val request = requestResponse(method = "POST", bodyBytes = byteArrayOf(-1, 1, 2, -2, 1, 2))
        assertEquals(
            "ffuf -c -u 'https://example.com/' -d \$'\\xff\\x01\\x02\\xfeFUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, byteArrayOf(1, 2), occurrence = 1)),
        )
    }

    @Test
    fun `repeated method and header name text is only replaced at the selection`() {
        val methodRequest = requestResponse(method = "TESTTEST", path = "/TEST")
        assertEquals(
            "ffuf -c -u 'https://example.com/TEST' -X 'TESTFUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(methodRequest, selectionOf(methodRequest, "TEST", occurrence = 1)),
        )
        val headerRequest = requestResponse(headers = listOf("X-test-test" to "test"))
        assertEquals(
            "ffuf -c -u 'https://example.com/' -H 'X-test-FUZZ: test' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(headerRequest, selectionOf(headerRequest, "test", occurrence = 1)),
        )
    }

    @Test
    fun `omitted method selection does not replace identical text in the path`() {
        val request = requestResponse(path = "/GET")
        assertEquals(
            "ffuf -c -u 'https://example.com/GET#FUZZ' -w <(seq 1 10)",
            FfufCommandEncoder.encode(request, selectionOf(request, "GET")),
        )
    }

    @Test
    fun `header whitespace normalization does not move the selection`() {
        val request = requestResponse(
            headers = listOf("User-Agent" to "test test"),
            rawBytes = "GET / HTTP/1.1\r\nUser-Agent:\t  test test   \r\n\r\n".toByteArray(),
        )
        assertEquals(
            "ffuf -c -u 'https://example.com/' -H 'User-Agent: test FUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "test", occurrence = 1)),
        )
    }

    @Test
    fun `absolute form request target preserves selection offsets`() {
        val request = requestResponse(
            url = "https://example.com/test/test", headers = listOf("Host" to "example.com"),
            rawBytes = "GET https://example.com/test/test HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray(),
        )
        assertEquals(
            "ffuf -c -u 'https://example.com/test/FUZZ' -w <(seq 1 10) -ac",
            FfufCommandEncoder.encode(request, selectionOf(request, "test", occurrence = 1)),
        )
    }

    @Test
    fun `existing fragment is replaced by the fallback`() {
        assertEquals(
            "ffuf -c -u 'https://example.com/?a=1#FUZZ' -w <(seq 1 10)",
            FfufCommandEncoder.encode(requestResponse(url = "https://example.com/?a=1#old")),
        )
    }

    @Test
    fun `cookies are joined into one argument and virtual host override is kept`() {
        assertEquals(
            "ffuf -c -u 'http://127.0.0.1:8080/#FUZZ' -H 'Host: internal.example' -b 'a=1; b=2' -w <(seq 1 10)",
            FfufCommandEncoder.encode(requestResponse(
                url = "http://127.0.0.1:8080/",
                headers = listOf("Host" to "internal.example", "Cookie" to "a=1", "cookie" to "b=2"),
            )),
        )
    }

    @Test
    fun `literal at sign in data is not mistaken for curl file syntax`() {
        val actual = FfufCommandEncoder.encode(requestResponse(method = "POST", body = "@file"))
        assertEquals("ffuf -c -u 'https://example.com/#FUZZ' -d '@file' -w <(seq 1 10)", actual)
        assertFalse("-X" in actual)
    }

    private fun escapeExpected(input: String): String {
        return buildString {
            for (ch in input) {
                when (ch) {
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    '\\' -> append("\\\\")
                    '\'' -> append("\\'")
                    else -> append(ch)
                }
            }
        }
    }
}
