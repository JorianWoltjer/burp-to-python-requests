package com.jorianwoltjer.burptopythonrequests

import kotlin.test.Test
import kotlin.test.assertEquals

class PythonTemplateGeneratorTest {
    @Test
    fun `writes host from the request origin`() {
        val actual = PythonTemplateGenerator.generate(
            requestResponse(url = "https://example.com:8443/api/v1/users")
        )

        assertEquals(
            """
            import requests

            HOST = "https://example.com:8443"

            s = requests.Session()

            """.trimIndent() + "\n",
            actual,
        )
    }

    @Test
    fun `keeps authorization and cookie on the session`() {
        val actual = PythonTemplateGenerator.generate(
            requestResponse(
                headers = listOf(
                    "Host" to "example.com",
                    "Authorization" to "Bearer secret",
                    "Cookie" to "sid=1",
                    "X-Request-Id" to "abc",
                )
            )
        )

        assertEquals(
            """
            import requests

            HOST = "https://example.com"

            s = requests.Session()
            s.headers.update({
                "Authorization": "Bearer secret",
                "Cookie": "sid=1",
                "X-Request-Id": "abc"
            })

            """.trimIndent() + "\n",
            actual,
        )
    }

    @Test
    fun `escapes quotes in session header values`() {
        val actual = PythonTemplateGenerator.generate(
            requestResponse(
                url = "https://example.com/",
                headers = listOf("Authorization" to "Bearer \"abc\""),
            )
        )

        assertEquals(
            """
            import requests

            HOST = "https://example.com"

            s = requests.Session()
            s.headers.update({
                "Authorization": "Bearer \"abc\""
            })

            """.trimIndent() + "\n",
            actual,
        )
    }
}
