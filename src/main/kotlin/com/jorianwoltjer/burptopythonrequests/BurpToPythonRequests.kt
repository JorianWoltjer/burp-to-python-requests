package com.jorianwoltjer.burptopythonrequests

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse.SelectionContext
import java.awt.Component
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import javax.swing.JMenuItem
import kotlin.jvm.optionals.getOrNull

@Suppress("unused")
class BurpToPythonRequests : BurpExtension {
    override fun initialize(api: MontoyaApi?) {
        if (api == null) {
            return
        }

        api.extension().setName("To Python Requests")
        api.logging().logToOutput("Starting To Python Requests extension...")

        api.userInterface().registerContextMenuItemsProvider(MyContextMenuProvider(api))
    }
}

class MyContextMenuProvider(
    private val api: MontoyaApi,
    private val copyToClipboard: (String) -> Unit = { text ->
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
    },
): ContextMenuItemsProvider {
    override fun provideMenuItems(event: ContextMenuEvent?): List<Component?>? {
        if (event == null || (event.messageEditorRequestResponse().isEmpty && event.selectedRequestResponses().isEmpty())) {
            api.logging().logToOutput("No request found in context menu event.")
            return null
        }
        val editor = event.messageEditorRequestResponse().getOrNull()
        val requestResponse = editor?.requestResponse()
            ?: event.selectedRequestResponses().firstOrNull()
            ?: return null

        val item = JMenuItem("Copy Python request")
        item.addActionListener {
            api.logging().logToOutput("Copying requests...")
            val pythonCode = PythonRequestsConverter.convert(requestResponse)
            copyToClipboard(pythonCode)
        }
        val item2 = JMenuItem("Copy Python template")
        item2.addActionListener {
            api.logging().logToOutput("Copying template...")
            val pythonCode = PythonTemplateGenerator.generate(requestResponse)
            copyToClipboard(pythonCode)
        }
        val ffufItem = JMenuItem("Copy ffuf command")
        ffufItem.addActionListener {
            api.logging().logToOutput("Copying ffuf command...")
            val selection = editor?.takeIf { it.selectionContext() == SelectionContext.REQUEST }
                ?.selectionOffsets()?.getOrNull()
            val command = FfufCommandEncoder.encode(requestResponse, selection)
            copyToClipboard(command)
        }
        return mutableListOf(item, item2, ffufItem)
    }
}
