package com.biometricsignature

import java.io.IOException
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class KeyFileCleanupTest {
    @get:Rule val scratch = TemporaryFolder()

    @Test
    fun `bulk cleanup removes only managed EC names including legacy and staging files`() {
        val records = listOf(null, "", "client.v1", "é".repeat(75)).flatMap { alias ->
            listOf(Constants.ecWrappedFilename(alias), Constants.ecPubFilename(alias))
        }.flatMap { listOf(scratch.newFile(it), scratch.newFile("$it.tmp")) }
        val unrelated = listOf(
            "biometric_ec_public_notes.txt", "biometric_ec_wrapped_private.bin.bak",
            "biometric_ec_pub_example.bin", "biometric_ec_wrapped_other.der",
            "biometric_ec_pub.der.tmp.tmp", "biometric_ec_wrappedNotes.bin"
        ).map { scratch.newFile(it).apply { writeText("preserve") } }
        val directory = scratch.newFolder(Constants.ecWrappedFilename("folder"))

        scratch.root.deleteAllEcKeyFiles()

        records.forEach { assertFalse(it.name, it.exists()) }
        unrelated.forEach { assertEquals(it.name, "preserve", it.readText()) }
        assertTrue(directory.isDirectory)
    }

    @Test
    fun `alias and bulk cleanup never overwrite link targets or remove directories`() {
        val target = scratch.newFile("unrelated").apply { writeText("preserve") }
        val linked = scratch.root.resolve(Constants.ecWrappedFilename("one"))
        val hardLink = scratch.root.resolve(Constants.ecPubFilename("two"))
        Files.createSymbolicLink(linked.toPath(), target.toPath())
        Files.createLink(hardLink.toPath(), target.toPath())
        scratch.root.deleteEcKeyFiles("one")
        assertFalse(Files.isSymbolicLink(linked.toPath()))
        assertTrue(hardLink.exists())
        assertEquals("preserve", target.readText())
        scratch.root.deleteAllEcKeyFiles()
        assertFalse(hardLink.exists())
        assertEquals("preserve", target.readText())

        val directory = scratch.newFolder(Constants.ecPubFilename("three"))
        assertThrows(IOException::class.java) { scratch.root.deleteEcKeyFiles("three") }
        assertTrue(directory.isDirectory)
    }

    @Test
    fun `X-Wing cleanup recognizes legacy names and exact digest records only`() {
        assertTrue(isXWingRecordFile("biometric_xwing.bin"))
        assertTrue(isXWingRecordFile("biometric_xwing_.bin.tmp"))
        assertTrue(isXWingRecordFile("biometric_xwing_alias.with.dots.bin"))
        assertTrue(isXWingRecordFile(xWingRecordFilename("client")))
        assertFalse(isXWingRecordFile("biometric_xwing.notes.bin"))
        assertFalse(isXWingRecordFile("biometric_xwing.1234.bin.tmp"))
        assertFalse(isXWingRecordFile("biometric_xwing_a/b.bin"))
    }
}
