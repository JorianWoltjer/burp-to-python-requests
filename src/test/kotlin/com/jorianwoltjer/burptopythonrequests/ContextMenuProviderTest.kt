package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Range
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse.SelectionContext
import io.mockk.every
import io.mockk.mockk
import java.util.Optional
import javax.swing.JMenuItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class ContextMenuProviderTest {
    private val api = mockk<MontoyaApi>(relaxed = true)

    @Test
    fun `request selection is copied as a single ffuf command`() {
        assertEquals(
            "ffuf -c -u 'https://example.com/FUZZ' -w <(seq 1 10) -ac",
            copyFromEditor(SelectionContext.REQUEST, 5, 11),
        )
    }

    @Test
    fun `editor passes the exact occurrence selected in a repeated path`() {
        val request = requestResponse(path = "/test/test", headers = listOf("Host" to "example.com"))
        for ((occurrence, path) in listOf("/FUZZ/test", "/test/FUZZ").withIndex()) {
            val range = selectionOf(request, "test", occurrence)
            assertEquals(
                "ffuf -c -u 'https://example.com$path' -w <(seq 1 10) -ac",
                copyFromEditor(SelectionContext.REQUEST, range.startIndexInclusive(), range.endIndexExclusive(), request = request),
            )
        }
    }

    @Test
    fun `editor without a selection uses the fragment fallback`() {
        assertEquals(
            "ffuf -c -u 'https://example.com/chosen#FUZZ' -w <(seq 1 10)",
            copyFromEditor(SelectionContext.REQUEST, 0, 0, hasSelection = false),
        )
    }

    @Test
    fun `response selections and invalid request ranges are ignored`() {
        for ((context, start, end) in listOf(
            Triple(SelectionContext.RESPONSE, 5, 11),
            Triple(SelectionContext.REQUEST, 5, 5),
            Triple(SelectionContext.REQUEST, -1, 5),
            Triple(SelectionContext.REQUEST, 5, 1000),
        )) {
            assertEquals("ffuf -c -u 'https://example.com/chosen#FUZZ' -w <(seq 1 10)", copyFromEditor(context, start, end))
        }
    }

    @Test
    fun `single line selection in user agent keeps the header`() {
        val raw = "GET /chosen HTTP/1.1\r\nUser-Agent: browser\r\nAccept: */*\r\n\r\n"
        val request = requestResponse(
            path = "/chosen", rawBytes = raw.toByteArray(),
            headers = listOf("User-Agent" to "browser", "Accept" to "*/*"),
        )
        val start = raw.indexOf("browser")
        assertEquals(
            "ffuf -c -u 'https://example.com/chosen' -H 'User-Agent: FUZZ' -w <(seq 1 10) -ac",
            copyFromEditor(SelectionContext.REQUEST, start, start + "browser".length, request = request),
        )
        assertEquals(
            "ffuf -c -u 'https://example.com/chosen#FUZZ' -w <(seq 1 10)",
            copyFromEditor(SelectionContext.RESPONSE, start, start + "browser".length, request = request),
        )
    }

    @Test
    fun `selection spanning header lines is ignored`() {
        val raw = "GET /chosen HTTP/1.1\r\nUser-Agent: browser\r\nAccept: */*\r\n\r\n"
        val request = requestResponse(
            path = "/chosen", rawBytes = raw.toByteArray(),
            headers = listOf("User-Agent" to "browser", "Accept" to "*/*"),
        )
        assertEquals(
            "ffuf -c -u 'https://example.com/chosen#FUZZ' -w <(seq 1 10)",
            copyFromEditor(SelectionContext.REQUEST, raw.indexOf("browser"), raw.indexOf("*/*") + 3, request = request),
        )
    }

    @Test
    fun `history selection uses the first request without requiring an editor`() {
        val event = mockk<ContextMenuEvent>()
        every { event.messageEditorRequestResponse() } returns Optional.empty()
        every { event.selectedRequestResponses() } returns listOf(requestResponse(), requestResponse(path = "/other"))
        var copied = ""
        val items = MyContextMenuProvider(api) { copied = it }.provideMenuItems(event)!!
        assertEquals(listOf("Copy Python request", "Copy Python template", "Copy ffuf command"), items.map { (it as JMenuItem).text })
        (items.last() as JMenuItem).doClick()
        assertEquals("ffuf -c -u 'https://example.com/#FUZZ' -w <(seq 1 10)", copied)
    }

    @Test
    fun `no request provides no menu items`() {
        val event = mockk<ContextMenuEvent>()
        every { event.messageEditorRequestResponse() } returns Optional.empty()
        every { event.selectedRequestResponses() } returns emptyList()
        assertNull(MyContextMenuProvider(api).provideMenuItems(event))
        assertNull(MyContextMenuProvider(api).provideMenuItems(null as ContextMenuEvent?))
    }

    private fun copyFromEditor(
        context: SelectionContext,
        start: Int,
        end: Int,
        hasSelection: Boolean = true,
        request: HttpRequestResponse = requestResponse(
            path = "/chosen", rawBytes = "GET /chosen HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray(),
        ),
    ): String {
        val range = mockk<Range>()
        every { range.startIndexInclusive() } returns start
        every { range.endIndexExclusive() } returns end
        val editor = mockk<MessageEditorHttpRequestResponse>()
        every { editor.requestResponse() } returns request
        every { editor.selectionContext() } returns context
        every { editor.selectionOffsets() } returns if (hasSelection) Optional.of(range) else Optional.empty()
        val event = mockk<ContextMenuEvent>()
        every { event.messageEditorRequestResponse() } returns Optional.of(editor)
        var copied = ""
        val items = MyContextMenuProvider(api) { copied = it }.provideMenuItems(event)!!
        (items.last() as JMenuItem).doClick()
        return copied
    }
}
