package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.http.message.ContentType
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MultipartParserTest {
    @Test
    fun `returns empty result when there are no body parameters`() {
        val result = MultipartParser.parse(
            requestResponse(contentType = ContentType.MULTIPART).request()
        )

        assertTrue(result.fields.isEmpty())
        assertTrue(result.files.isEmpty())
    }

    @Test
    fun `classifies parts without a filename as fields`() {
        val multipart = buildMultipart(MultipartPart("note", "hello"))

        val result = MultipartParser.parse(
            requestResponse(
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                rawBytes = multipart.bytes,
            ).request()
        )

        assertEquals(listOf(MultipartParser.Field("note", "hello")), result.fields)
        assertTrue(result.files.isEmpty())
    }

    @Test
    fun `extracts file name content type and bytes`() {
        val content = byteArrayOf(0x00, 0x01, 0xFF.toByte(), 'A'.code.toByte())
        val multipart = buildMultipart(
            MultipartPart("upload", content, filename = "a.bin", contentType = "application/octet-stream"),
        )

        val result = MultipartParser.parse(
            requestResponse(
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                rawBytes = multipart.bytes,
            ).request()
        )

        assertTrue(result.fields.isEmpty())
        assertEquals(1, result.files.size)
        val file = result.files.single()
        assertEquals("upload", file.name)
        assertEquals("a.bin", file.filename)
        assertEquals("application/octet-stream", file.contentType)
        assertContentEquals(content, file.content)
    }

    @Test
    fun `prefers filename star over a quoted filename`() {
        val multipart = buildMultipart(
            MultipartPart(
                name = "upload",
                value = "data",
                filename = "plain.txt",
                extraDisposition = "; filename*=utf-8''star.txt",
            )
        )

        val result = MultipartParser.parse(
            requestResponse(
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                rawBytes = multipart.bytes,
            ).request()
        )

        assertEquals("star.txt", result.files.single().filename)
    }

    @Test
    fun `decodes percent-encoded filename star values`() {
        val multipart = buildMultipart(
            MultipartPart(
                name = "upload",
                value = "data",
                extraDisposition = "; filename*=utf-8''%E2%82%ACrate.txt",
            )
        )

        val result = MultipartParser.parse(
            requestResponse(
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                rawBytes = multipart.bytes,
            ).request()
        )

        assertEquals("\u20ACrate.txt", result.files.single().filename)
    }

    @Test
    fun `uses a multipart attribute as the filename`() {
        val multipart = buildMultipart(MultipartPart("upload", "data"))

        val result = MultipartParser.parse(
            requestResponse(
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                multipartAttributes = listOf("upload" to "from-attr.bin"),
                rawBytes = multipart.bytes,
            ).request()
        )

        assertTrue(result.fields.isEmpty())
        assertEquals("from-attr.bin", result.files.single().filename)
        assertNull(result.files.single().contentType)
    }

    @Test
    fun `defaults the filename when a part is marked as a file without one`() {
        val multipart = buildMultipart(MultipartPart("upload", "data"))

        val result = MultipartParser.parse(
            requestResponse(
                contentType = ContentType.MULTIPART,
                parsedBodyParams = multipart.bodyParams,
                multipartAttributes = listOf("upload" to null),
                rawBytes = multipart.bytes,
            ).request()
        )

        assertEquals("file", result.files.single().filename)
    }
}
