package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.http.message.ContentType
import burp.api.montoya.http.message.MimeType
import kotlin.test.Test
import kotlin.test.assertEquals

class PythonRequestsConverterTest {
    @Test
    fun `get request without extras generates a session call`() {
        val actual = PythonRequestsConverter.convert(requestResponse())

        assertEquals(
            indented(
                "get_index",
                """
                r = s.get(HOST + "/")
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `url parameters are decoded and passed as params`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                path = "/search",
                urlParams = listOf("q" to "hello%20world", "page" to "2", "broken" to "%"),
            )
        )

        assertEquals(
            indented(
                "get_search",
                """
                r = s.get(HOST + "/search", params={"q": "hello world", "page": "2", "broken": "%"})
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `form body is url-decoded into a data dict`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/login",
                contentType = ContentType.URL_ENCODED,
                bodyParams = listOf("user" to "a%2Bb", "pass" to "p%26q"),
            )
        )

        assertEquals(
            indented(
                "post_login",
                """
                data = {
                    "user": "a+b",
                    "pass": "p&q"
                }
                r = s.post(HOST + "/login", data=data)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `non-urlencoded bodies stay a raw string even if params were parsed`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/plain",
                contentType = ContentType.NONE,
                headers = listOf("Content-Type" to "text/plain"),
                bodyParams = listOf("user" to "a", "pass" to "b"),
                body = "user=a&pass=b",
            )
        )

        assertEquals(
            indented(
                "post_plain",
                """
                data = "user=a&pass=b"
                headers = {
                    "Content-Type": "text/plain"
                }
                r = s.post(HOST + "/plain", data=data, headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `octet-stream stays raw even when burp parsed the body as form params`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/blob",
                contentType = ContentType.URL_ENCODED,
                headers = listOf("Content-Type" to "application/octet-stream"),
                bodyParams = listOf("a" to ""),
                body = "a",
            )
        )

        assertEquals(
            indented(
                "post_blob",
                """
                data = "a"
                headers = {
                    "Content-Type": "application/octet-stream"
                }
                r = s.post(HOST + "/blob", data=data, headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `json body is pretty-printed and passed as json`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/api",
                contentType = ContentType.JSON,
                body = """{"id":1,"items":[2,3]}""",
            )
        )

        assertEquals(
            indented(
                "post_api",
                """
                data = {
                    "id": 1,
                    "items": [
                        2,
                        3
                    ]
                }
                r = s.post(HOST + "/api", json=data)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `json booleans and null become python literals without rewriting strings`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/api",
                contentType = ContentType.JSON,
                body = """{"ok":true,"note":"a true b false null","missing":null,"flag":false}""",
            )
        )

        assertEquals(
            indented(
                "post_api",
                """
                data = {
                    "ok": True,
                    "note": "a true b false null",
                    "missing": None,
                    "flag": False
                }
                r = s.post(HOST + "/api", json=data)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `json infinity and nan become python float calls without rewriting strings`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/api",
                contentType = ContentType.JSON,
                body = """{"max":Infinity,"min":-Infinity,"missing":NaN,"note":"Infinity NaN"}""",
            )
        )

        assertEquals(
            indented(
                "post_api",
                """
                data = {
                    "max": float('inf'),
                    "min": float('-inf'),
                    "missing": float('nan'),
                    "note": "Infinity NaN"
                }
                r = s.post(HOST + "/api", json=data)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `invalid json falls back to raw body and content type`() {
        val body = """{"ok": true, "note": "a true b""""
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/api",
                contentType = ContentType.JSON,
                headers = listOf("Content-Type" to "application/json"),
                body = body,
            )
        )

        assertEquals(
            indented(
                "post_api",
                """
                data = '{"ok": true, "note": "a true b"'
                headers = {
                    "Content-Type": "application/json"
                }
                r = s.post(HOST + "/api", data=data, headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `multipart text fields without files use files tuples with none filename`() {
        val multipart = buildMultipart(MultipartPart("x", "y"), MultipartPart("note", "hello"))

        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/form",
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                rawBytes = multipart.bytes,
            )
        )

        assertEquals(
            indented(
                "post_form",
                """
                files = {
                    "x": (None, "y"),
                    "note": (None, "hello")
                }
                r = s.post(HOST + "/form", files=files)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `duplicate multipart text fields are emitted as files tuples`() {
        val multipart = buildMultipart(MultipartPart("tag", "python"), MultipartPart("tag", "requests"))

        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/form",
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                rawBytes = multipart.bytes,
            )
        )

        assertEquals(
            indented(
                "post_form",
                """
                files = [
                    ("tag", (None, "python")),
                    ("tag", (None, "requests"))
                ]
                r = s.post(HOST + "/form", files=files)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `duplicate url parameters are emitted as tuples`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                path = "/search",
                urlParams = listOf("tag" to "python", "tag" to "requests", "user_id" to "12345"),
            )
        )

        assertEquals(
            indented(
                "get_search",
                """
                r = s.get(HOST + "/search", params=[("tag", "python"), ("tag", "requests"), ("user_id", "12345")])
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `duplicate form fields are emitted as tuples`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/tags",
                contentType = ContentType.URL_ENCODED,
                bodyParams = listOf("tag" to "python", "tag" to "requests", "user_id" to "12345"),
            )
        )

        assertEquals(
            indented(
                "post_tags",
                """
                data = [
                    ("tag", "python"),
                    ("tag", "requests"),
                    ("user_id", "12345")
                ]
                r = s.post(HOST + "/tags", data=data)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `duplicate multipart files are emitted as tuples`() {
        val multipart = buildMultipart(
            MultipartPart("upload", "a", filename = "a.txt", contentType = "text/plain"),
            MultipartPart("upload", "b", filename = "b.txt", contentType = "text/plain"),
        )

        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/upload",
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                multipartAttributes = multipart.attributes,
                rawBytes = multipart.bytes,
            )
        )

        assertEquals(
            indented(
                "post_upload",
                """
                files = [
                    ("upload", ("a.txt", b"a", "text/plain")),
                    ("upload", ("b.txt", b"b", "text/plain"))
                ]
                r = s.post(HOST + "/upload", files=files)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `custom http methods use session request`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(method = "PROPFIND", path = "/dav")
        )

        assertEquals(
            indented(
                "propfind_dav",
                """
                r = s.request("PROPFIND", HOST + "/dav")
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `xml bodies keep content type and a string data payload`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/soap",
                contentType = ContentType.XML,
                headers = listOf("Content-Type" to "application/xml"),
                body = "<root>true</root>",
            )
        )

        assertEquals(
            indented(
                "post_soap",
                """
                data = "<root>true</root>"
                headers = {
                    "Content-Type": "application/xml"
                }
                r = s.post(HOST + "/soap", data=data, headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `binary bodies use a bytestring payload`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/blob",
                contentType = ContentType.UNKNOWN,
                headers = listOf("Content-Type" to "application/octet-stream"),
                bodyBytes = byteArrayOf(0x00, 0x01, 0xFF.toByte()),
            )
        )

        assertEquals(
            indented(
                "post_blob",
                """
                data = b"\x00\x01\xFF"
                headers = {
                    "Content-Type": "application/octet-stream"
                }
                r = s.post(HOST + "/blob", data=data, headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `multipart fields and files are emitted together`() {
        val multipart = buildMultipart(
            MultipartPart("note", "hello"),
            MultipartPart("upload", byteArrayOf(0x00, 'h'.code.toByte()), filename = "a.bin", contentType = "application/octet-stream"),
        )

        val actual = PythonRequestsConverter.convert(
            requestResponse(
                method = "POST",
                path = "/upload",
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                multipartAttributes = multipart.attributes,
                rawBytes = multipart.bytes,
            )
        )

        assertEquals(
            indented(
                "post_upload",
                """
                files = {
                    "note": (None, "hello"),
                    "upload": ("a.bin", b"\x00h", "application/octet-stream")
                }
                r = s.post(HOST + "/upload", files=files)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `ignored headers are omitted and custom headers are kept`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                headers = listOf(
                    "Host" to "example.com",
                    "Cookie" to "sid=1",
                    "Authorization" to "Bearer secret",
                    "X-Request-Id" to "abc",
                    "X-Custom" to "yes",
                )
            )
        )

        assertEquals(
            indented(
                "get_index",
                """
                headers = {
                    "X-Request-Id": "abc",
                    "X-Custom": "yes"
                }
                r = s.get(HOST + "/", headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `json responses return r json`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(responseMimeType = MimeType.JSON)
        )

        assertEquals(
            indented(
                "get_index",
                """
                r = s.get(HOST + "/")
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.json()
                """
            ),
            actual,
        )
    }

    @Test
    fun `non-json responses return r text`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(responseMimeType = MimeType.HTML)
        )

        assertEquals(
            indented(
                "get_index",
                """
                r = s.get(HOST + "/")
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `special characters in strings are escaped`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                path = "/a\"b\\c",
                headers = listOf("X-Data" to "tab\tquote\"tick'hex\u0001uni\u1234"),
            )
        )

        assertEquals(
            indented(
                "get_a_b_c",
                """
                headers = {
                    "X-Data": "tab\tquote\"tick\'hex\x01uni\u1234"
                }
                r = s.get(HOST + '/a"b\\c', headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `strings with double quotes and no single quotes use single quotes`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                headers = listOf("X-Json" to """{"a":1}"""),
            )
        )

        assertEquals(
            indented(
                "get_index",
                """
                headers = {
                    "X-Json": '{"a":1}'
                }
                r = s.get(HOST + "/", headers=headers)
                assert r.ok, f"{r.status_code}: {r.text}"

                return r.text
                """
            ),
            actual,
        )
    }

    @Test
    fun `multiline values use triple quotes and are not reindented`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                headers = listOf("X-Note" to "hello\nworld"),
            )
        )

        assertEquals(
            buildString {
                appendLine("def get_index():")
                appendLine("    headers = {")
                appendLine("        \"X-Note\": \"\"\"hello")
                appendLine("world\"\"\"")
                appendLine("    }")
                appendLine("    r = s.get(HOST + \"/\", headers=headers)")
                appendLine("    assert r.ok, f\"{r.status_code}: {r.text}\"")
                appendLine()
                appendLine("    return r.text")
            },
            actual,
        )
    }

    @Test
    fun `crlf-only multiline values rewrite newlines for python`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                headers = listOf("X-Note" to "hello\r\nworld"),
            )
        )

        assertEquals(
            buildString {
                appendLine("def get_index():")
                appendLine("    headers = {")
                appendLine("        \"X-Note\": \"\"\"hello")
                appendLine("world\"\"\".replace('\\n', '\\r\\n')")
                appendLine("    }")
                appendLine("    r = s.get(HOST + \"/\", headers=headers)")
                appendLine("    assert r.ok, f\"{r.status_code}: {r.text}\"")
                appendLine()
                appendLine("    return r.text")
            },
            actual,
        )
    }

    @Test
    fun `content containing triple double quotes switches delimiter`() {
        val actual = PythonRequestsConverter.convert(
            requestResponse(
                headers = listOf("X-Note" to "say \"\"\"hello\"\"\"\nnow"),
            )
        )

        assertEquals(
            buildString {
                appendLine("def get_index():")
                appendLine("    headers = {")
                appendLine("        \"X-Note\": '''say \"\"\"hello\"\"\"")
                appendLine("now'''")
                appendLine("    }")
                appendLine("    r = s.get(HOST + \"/\", headers=headers)")
                appendLine("    assert r.ok, f\"{r.status_code}: {r.text}\"")
                appendLine()
                appendLine("    return r.text")
            },
            actual,
        )
    }

    @Test
    fun `function names are derived from method and path`() {
        assertEquals("get_index", PythonRequestsConverter.pathToFunctionName("GET", "/"))
        assertEquals("post_login", PythonRequestsConverter.pathToFunctionName("POST", "/login"))
        assertEquals("get_api_v1_users", PythonRequestsConverter.pathToFunctionName("GET", "/api/v1/users"))
        assertEquals("get_page", PythonRequestsConverter.pathToFunctionName("GET", "/page.html"))
        assertEquals("get_request_2fa", PythonRequestsConverter.pathToFunctionName("GET", "/2fa"))
        assertEquals("get_search", PythonRequestsConverter.pathToFunctionName("GET", "/search?q=1"))
        assertEquals("propfind_dav", PythonRequestsConverter.pathToFunctionName("PROPFIND", "/dav"))
    }
}
