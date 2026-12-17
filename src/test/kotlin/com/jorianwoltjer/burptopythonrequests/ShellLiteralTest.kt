package com.jorianwoltjer.burptopythonrequests

import kotlin.test.Test
import kotlin.test.assertEquals

class ShellLiteralTest {
    @Test
    fun `plain values use single quotes`() {
        assertEquals("'https://example.com/'", ShellLiteral.quote("https://example.com/"))
        assertEquals("'POST'", ShellLiteral.quote("POST"))
        assertEquals("'X-Custom: yes'", ShellLiteral.quote("X-Custom: yes"))
        assertEquals("""'{"a":1}'""", ShellLiteral.quote("""{"a":1}"""))
        assertEquals("'foo\\bar'", ShellLiteral.quote("foo\\bar"))
        assertEquals("''", ShellLiteral.quote(""))
    }

    @Test
    fun `single quotes and controls use ansi-c quoting`() {
        assertEquals("\$'it\\'s'", ShellLiteral.quote("it's"))
        assertEquals("\$'hello\\nworld'", ShellLiteral.quote("hello\nworld"))
        assertEquals("\$'hello\\r\\nworld'", ShellLiteral.quote("hello\r\nworld"))
        assertEquals("\$'tab\\there'", ShellLiteral.quote("tab\there"))
        assertEquals("\$'hex\\x01uni'", ShellLiteral.quote("hex\u0001uni"))
        assertEquals("\$'quote\\'and\\\\slash'", ShellLiteral.quote("quote'and\\slash"))
    }

    @Test
    fun `utf8 text stays a unicode string`() {
        assertEquals("'café'", ShellLiteral.quote("café"))
        assertEquals("\$'it\\'s 😀'", ShellLiteral.quote("it's 😀"))
        assertEquals("\$'\\u0085'", ShellLiteral.quote("\u0085"))
    }

    @Test
    fun `binary bodies use ansi-c hex escapes`() {
        assertEquals(
            "\$'\\x00\\x01\\xff'",
            ShellLiteral.quote(byteArrayOf(0x00, 0x01, 0xFF.toByte())),
        )
    }

    @Test
    fun `utf8 byte arrays reuse string quoting`() {
        assertEquals("'hello'", ShellLiteral.quote("hello".toByteArray()))
        assertEquals("\$'a\\nb'", ShellLiteral.quote("a\nb".toByteArray()))
    }

    @Test
    fun `printf escapes binary bytes without putting nul in argv`() {
        assertEquals("printf %b '\\x00\\x01\\xff'", ShellLiteral.printBytes(byteArrayOf(0, 1, -1)))
        assertEquals("printf %b '100%\\\\c\\r\\n'", ShellLiteral.printBytes("100%\\c\r\n".toByteArray()))
        assertEquals("printf %b \$'it\\'s'", ShellLiteral.printBytes("it's".toByteArray()))
    }
}
