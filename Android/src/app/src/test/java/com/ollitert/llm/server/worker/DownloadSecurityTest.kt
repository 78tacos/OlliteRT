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

package com.ollitert.llm.server.worker

import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class DownloadSecurityTest {
  @get:Rule val temp = TemporaryFolder()

  @Test
  fun openCustomDownloadConnectionAllowsSafeHttpsRedirect() {
    val start = URL("https://models.example.test/a.litertlm")
    val first = mockResponse(HttpURLConnection.HTTP_MOVED_TEMP)
    every { first.getHeaderField("Location") } returns "https://cdn.example.test/a.litertlm"
    val second = mockResponse(HttpURLConnection.HTTP_OK)

    val result = openCustomDownloadConnection(start, 128L) { url ->
      if (url.host == "models.example.test") first else second
    }

    assertSame(second, result)
    verify { first.disconnect() }
    verify { second.setRequestProperty("Range", "bytes=128-") }
  }

  @Test
  fun openCustomDownloadConnectionRejectsHttpsToHttpDowngrade() {
    val start = URL("https://models.example.test/a.litertlm")
    val redirect = mockResponse(HttpURLConnection.HTTP_MOVED_TEMP)
    every { redirect.getHeaderField("Location") } returns "http://insecure.example.test/a.litertlm"

    assertThrows(IOException::class.java) {
      openCustomDownloadConnection(start, 0L) { redirect }
    }
    verify { redirect.disconnect() }
  }

  @Test
  fun openCustomDownloadConnectionRejectsUserInfoAndNonHttpSchemes() {
    assertThrows(IOException::class.java) {
      openCustomDownloadConnection(URL("https://user:pass@models.example.test/a.litertlm"), 0L) {
        error("Should reject before opening")
      }
    }
    assertThrows(IOException::class.java) {
      openCustomDownloadConnection(URL("file:///etc/passwd"), 0L) {
        error("Should reject before opening")
      }
    }
  }

  @Test
  fun openCustomDownloadConnectionRejectsExcessiveRedirects() {
    val start = URL("https://models.example.test/loop")
    val redirect = mockResponse(HttpURLConnection.HTTP_MOVED_TEMP)
    every { redirect.getHeaderField("Location") } returns "https://models.example.test/loop"

    assertThrows(IOException::class.java) {
      openCustomDownloadConnection(start, 0L) { redirect }
    }
  }

  @Test
  fun resolveContainedFileRejectsTraversalSegments() {
    val root = temp.newFolder("files")
    val ok = resolveContainedFile(root, "model_dir", "abc123", "model.litertlm")
    assertEquals(File(root, "model_dir/abc123/model.litertlm").canonicalPath, ok.canonicalPath)

    assertThrows(SecurityException::class.java) { resolveContainedFile(root, "..", "escape") }
    assertThrows(SecurityException::class.java) { resolveContainedFile(root, "dir/sub") }
    assertThrows(SecurityException::class.java) { resolveContainedFile(root, "dir\\sub") }
    assertThrows(SecurityException::class.java) { resolveContainedFile(root, "bad\u0000name") }
    assertThrows(SecurityException::class.java) { resolveContainedFile(root, "") }
  }

  @Test
  fun extractZipArchiveBoundedExtractsValidArchiveAndBlocksZipBombsAndZipSlip() {
    val validZip = temp.newFile("valid.zip")
    ZipOutputStream(FileOutputStream(validZip)).use { zos ->
      zos.putNextEntry(ZipEntry("sub/model.txt"))
      zos.write("hello".toByteArray())
      zos.closeEntry()
    }
    val validOut = temp.newFolder("valid_out")
    extractZipArchiveBounded(validZip, validOut, maxTotalBytes = 1024L, maxEntries = 10)
    assertTrue(File(validOut, "sub/model.txt").readText() == "hello")

    val oversizedZip = temp.newFile("bomb.zip")
    ZipOutputStream(FileOutputStream(oversizedZip)).use { zos ->
      zos.putNextEntry(ZipEntry("big.bin"))
      zos.write(ByteArray(2048))
      zos.closeEntry()
    }
    val bombOut = temp.newFolder("bomb_out")
    assertThrows(SecurityException::class.java) {
      extractZipArchiveBounded(oversizedZip, bombOut, maxTotalBytes = 1024L, maxEntries = 10)
    }

    val manyEntriesZip = temp.newFile("many.zip")
    ZipOutputStream(FileOutputStream(manyEntriesZip)).use { zos ->
      repeat(5) { i ->
        zos.putNextEntry(ZipEntry("f$i.txt"))
        zos.write(byteArrayOf(1))
        zos.closeEntry()
      }
    }
    val manyOut = temp.newFolder("many_out")
    assertThrows(SecurityException::class.java) {
      extractZipArchiveBounded(manyEntriesZip, manyOut, maxTotalBytes = 1024L, maxEntries = 3)
    }

    val slipZip = temp.newFile("slip.zip")
    ZipOutputStream(FileOutputStream(slipZip)).use { zos ->
      zos.putNextEntry(ZipEntry("../evil.txt"))
      zos.write("pwned".toByteArray())
      zos.closeEntry()
    }
    val slipOut = temp.newFolder("slip_out")
    assertThrows(SecurityException::class.java) {
      extractZipArchiveBounded(slipZip, slipOut, maxTotalBytes = 1024L, maxEntries = 10)
    }

    val dirZip = temp.newFile("dir_valid.zip")
    ZipOutputStream(FileOutputStream(dirZip)).use { zos ->
      zos.putNextEntry(ZipEntry("empty_dir/"))
      zos.closeEntry()
    }
    val dirOut = temp.newFolder("dir_valid_out")
    extractZipArchiveBounded(dirZip, dirOut, maxTotalBytes = 1024L, maxEntries = 10)
    assertTrue(File(dirOut, "empty_dir").isDirectory)

    val dirBombZip = temp.newFile("dir_bomb.zip")
    ZipOutputStream(FileOutputStream(dirBombZip)).use { zos ->
      zos.putNextEntry(ZipEntry("payload/"))
      zos.write(ByteArray(4096))
      zos.closeEntry()
    }
    val dirBombOut = temp.newFolder("dir_bomb_out")
    assertThrows(SecurityException::class.java) {
      extractZipArchiveBounded(dirBombZip, dirBombOut, maxTotalBytes = 1024L, maxEntries = 10)
    }
  }

  private fun mockResponse(status: Int): HttpURLConnection = mockk(relaxed = true) {
    every { responseCode } returns status
  }
}
