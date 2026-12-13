/*
 * Copyright 2025-2026 @NightMean (https://github.com/NightMean)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.ollitert.llm.server.service

import android.content.Context
import android.content.SharedPreferences
import com.ollitert.llm.server.common.ServerMetrics
import com.ollitert.llm.server.data.model.RequestLogEntry
import com.ollitert.llm.server.data.prefs.ServerPrefs
import com.ollitert.llm.server.data.repository.RequestLogStore
import com.ollitert.llm.server.service.http.configureCors
import com.ollitert.llm.server.service.http.finalizeLogEntry
import com.ollitert.llm.server.service.http.httpBadRequest
import com.ollitert.llm.server.service.http.httpOkJson
import com.ollitert.llm.server.service.http.withRequestLogging
import com.ollitert.llm.server.service.inference.ModelLifecycle
import io.ktor.server.application.call
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.HttpURLConnection
import java.net.Socket
import java.net.URL

class KtorMiddlewareHardeningTest {

  @Before
  fun setUp() {
    RequestLogStore.resetForTesting()
    ServerMetrics.resetForTesting()
  }

  @After
  fun tearDown() {
    RequestLogStore.resetForTesting()
    ServerMetrics.resetForTesting()
  }

  @Test
  fun finalizeLogEntryOnlyAttachesInferenceMetricsToSuccessfulInferenceRequests() {
    ServerMetrics.recordTtfb(420L)
    ServerMetrics.recordInferenceMetrics(
      inputTokens = 100L,
      outputTokens = 37L,
      ttfbMs = 420L,
      generationMs = 2_000L,
    )

    RequestLogStore.add(RequestLogEntry(id = "health", method = "GET", path = "/health", isPending = true))
    finalizeLogEntry("health", 0L, httpOkJson("""{"status":"ok"}"""), null, """{"status":"ok"}""", "Gemma")

    RequestLogStore.add(RequestLogEntry(id = "failed-chat", method = "POST", path = "/v1/chat/completions", isPending = true))
    finalizeLogEntry("failed-chat", 0L, httpBadRequest("bad"), "{}", """{"error":"bad"}""", "Gemma")

    RequestLogStore.add(RequestLogEntry(id = "count-tokens", method = "POST", path = "/v1/messages/count_tokens", isPending = true))
    finalizeLogEntry("count-tokens", 0L, httpOkJson("""{"input_tokens":5}"""), "{}", """{"input_tokens":5}""", "Gemma")

    RequestLogStore.add(RequestLogEntry(id = "ok-chat", method = "POST", path = "/v1/chat/completions", isPending = true))
    finalizeLogEntry("ok-chat", 0L, httpOkJson("""{"id":"1"}"""), "{}", """{"id":"1"}""", "Gemma")

    val byId = RequestLogStore.entries.value.associateBy { it.id }
    assertEquals(0L, byId.getValue("health").ttfbMs)
    assertEquals(0.0, byId.getValue("health").decodeSpeed, 0.001)
    assertEquals(0L, byId.getValue("failed-chat").ttfbMs)
    assertEquals(0.0, byId.getValue("failed-chat").decodeSpeed, 0.001)
    assertEquals(0L, byId.getValue("count-tokens").ttfbMs)
    assertEquals(420L, byId.getValue("ok-chat").ttfbMs)
    assertEquals(18.5, byId.getValue("ok-chat").decodeSpeed, 0.001)
  }

  @Test
  fun chunkedRequestsSucceedAndAnthropicErrorsAndCorsHeadersWork() {
    val prefs = mockk<SharedPreferences>(relaxed = true) {
      every { getString("cors_allowed_origins", any()) } returns "*"
      every { getBoolean(any(), any()) } answers { secondArg() }
      every { getInt(any(), any()) } answers { secondArg() }
      every { getLong(any(), any()) } answers { secondArg() }
      every { getString(any(), any()) } answers {
        if (firstArg<String>() == "cors_allowed_origins") "*" else secondArg()
      }
    }
    val context = mockk<Context>(relaxed = true) {
      every { getSharedPreferences(any(), any()) } returns prefs
    }
    ServerPrefs.resetToDefaults(context)
    val lifecycle = mockk<ModelLifecycle>(relaxed = true)
    var idSeq = 0

    val server = embeddedServer(CIO, host = "127.0.0.1", port = 0) {
      configureCors(context)
      routing {
        post("/v1/messages") {
          withRequestLogging(
            call = call,
            serviceContext = context,
            defaultModel = null,
            keepAliveUnloadedModelName = null,
            nextLogId = { "log-${++idSeq}" },
            emitDebugStackTrace = { _, _, _ -> },
            modelLifecycle = lifecycle,
            admitModelRequest = false,
            anthropicRequest = true,
          ) { body, _, _, _, _, _ ->
            httpOkJson("""{"echo_len":${body.length},"echo":$body}""")
          }
        }
      }
    }.start(wait = false)

    try {
      val port = runBlocking { server.engine.resolvedConnectors().first().port }

      // 1. CORS preflight accepts x-api-key and anthropic-version
      val preflight = rawRequest(
        port,
        "OPTIONS /v1/messages HTTP/1.1\r\n" +
          "Host: 127.0.0.1:$port\r\n" +
          "Origin: https://client.example\r\n" +
          "Access-Control-Request-Method: POST\r\n" +
          "Access-Control-Request-Headers: content-type, x-api-key, anthropic-version\r\n" +
          "Connection: close\r\n\r\n",
      )
      assertTrue("Expected 2xx preflight, got ${preflight.first}", preflight.first in 200..299)

      // 2. Chunked transfer-encoding works
      val conn = URL("http://127.0.0.1:$port/v1/messages").openConnection() as HttpURLConnection
      conn.requestMethod = "POST"
      conn.doOutput = true
      conn.setRequestProperty("Content-Type", "application/json")
      conn.setChunkedStreamingMode(8)
      val payload = """{"hello":"chunked-world"}"""
      conn.outputStream.use { it.write(payload.toByteArray()) }
      assertEquals(200, conn.responseCode)
      val chunkedBody = conn.inputStream.bufferedReader().use { it.readText() }
      assertTrue(chunkedBody.contains("\"echo_len\":${payload.length}"))
      conn.disconnect()

      // 2b. Declared non-UTF-8 request charset is preserved
      val latinConn = URL("http://127.0.0.1:$port/v1/messages").openConnection() as HttpURLConnection
      latinConn.requestMethod = "POST"
      latinConn.doOutput = true
      latinConn.setRequestProperty("Content-Type", "application/json; charset=ISO-8859-1")
      val latinPayload = """{"word":"café"}"""
      latinConn.outputStream.use { it.write(latinPayload.toByteArray(Charsets.ISO_8859_1)) }
      assertEquals(200, latinConn.responseCode)
      val latinBody = latinConn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
      assertTrue("Expected ISO-8859-1 body to preserve café, got: $latinBody", latinBody.contains("café"))
      latinConn.disconnect()

      // 3. Oversized Content-Length on /v1/messages returns Anthropic error envelope
      val tooLarge = rawRequest(
        port,
        "POST /v1/messages HTTP/1.1\r\n" +
          "Host: 127.0.0.1:$port\r\n" +
          "Content-Type: application/json\r\n" +
          "Content-Length: 999999999\r\n" +
          "Connection: close\r\n\r\n",
      )
      assertEquals(413, tooLarge.first)
      assertTrue(tooLarge.second.contains("\"request_too_large\""))

      // 4. Negative Content-Length is rejected with 400
      val negativeLength = rawRequest(
        port,
        "POST /v1/messages HTTP/1.1\r\n" +
          "Host: 127.0.0.1:$port\r\n" +
          "Content-Type: application/json\r\n" +
          "Content-Length: -1\r\n" +
          "Connection: close\r\n\r\n",
      )
      assertEquals(400, negativeLength.first)
    } finally {
      server.stop(100, 1000)
      ServerPrefs.resetToDefaults(context)
    }
  }

  private fun rawRequest(port: Int, rawHttp: String): Pair<Int, String> {
    Socket("127.0.0.1", port).use { socket ->
      socket.soTimeout = 5_000
      socket.getOutputStream().write(rawHttp.toByteArray())
      socket.getOutputStream().flush()
      socket.shutdownOutput()
      val reader = socket.getInputStream().bufferedReader()
      val statusLine = reader.readLine()
      val status = statusLine.split(' ')[1].toInt()
      var contentLength = -1
      while (true) {
        val line = reader.readLine() ?: break
        if (line.isEmpty()) break
        if (line.startsWith("Content-Length:", ignoreCase = true)) {
          contentLength = line.substringAfter(':').trim().toIntOrNull() ?: -1
        }
      }
      val body = if (contentLength >= 0) {
        val chars = CharArray(contentLength)
        var read = 0
        while (read < contentLength) {
          val n = reader.read(chars, read, contentLength - read)
          if (n == -1) break
          read += n
        }
        String(chars, 0, read)
      } else {
        reader.readText()
      }
      return status to body
    }
  }
}
