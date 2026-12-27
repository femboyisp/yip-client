package com.femboyisp.yip.qr

import com.femboyisp.yip.data.EnrolResult
import com.femboyisp.yip.data.Profile
import com.femboyisp.yip.data.VpnRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TicketEnrolmentTest {

    private val existing = Profile(
        id = "p-home",
        name = "Home",
        networkId = "net-home",
        overlayIp = "fd00::1/64",
        localPrivateHex = "aa".repeat(32)
    )

    private fun ticket(id: String = "p-home", name: String = "Office", net: String = "net-office") =
        ParsedTicket(
            id = id,
            name = name,
            networkId = net,
            overlayIp = "fd00::5/64",
            localPrivateHex = "bb".repeat(32)
        )

    @Test
    fun aTicketNamingAnExistingIdGetsAFreshIdAndReplacesNothing() {
        val repo = VpnRepository()
        repo.enrollProfile(existing)
        repo.switchProfile(existing)

        // The link carries the id of the existing profile and other keys.
        val preview = TicketEnrolment.preview(ticket(id = "p-home"), repo.loadedProfiles(), TicketSource.LINK)
        assertNotEquals("p-home", preview.profile.id)
        assertEquals(32, preview.profile.id.length)

        val result = TicketEnrolment.add(repo, preview, switchTo = false)
        assertTrue(result is EnrolResult.Added)
        assertEquals(existing, repo.profiles.value.first { it.id == "p-home" })
        assertEquals(2, repo.profiles.value.size)
        assertEquals("the active profile is not switched", existing, repo.activeProfile.value)
    }

    @Test
    fun onlyAddAndSwitchChangesTheActiveProfile() {
        val repo = VpnRepository()
        repo.enrollProfile(existing)
        repo.switchProfile(existing)
        val preview = TicketEnrolment.preview(ticket(), repo.loadedProfiles(), TicketSource.LINK)
        val result = TicketEnrolment.add(repo, preview, switchTo = true)
        assertEquals(preview.profile, (result as EnrolResult.Added).profile)
        assertEquals(preview.profile, repo.activeProfile.value)
    }

    @Test
    fun withNoActiveProfileAddingStillDoesNotSwitch() {
        val repo = VpnRepository()
        val preview = TicketEnrolment.preview(ticket(), repo.loadedProfiles(), TicketSource.QR_CODE)
        TicketEnrolment.add(repo, preview, switchTo = false)
        assertNull(repo.activeProfile.value)
        assertEquals(listOf(preview.profile), repo.profiles.value)
    }

    @Test
    fun aProfileForTheSameNetworkOrWithTheSameNameNeedsConfirmation() {
        val plain = TicketEnrolment.preview(ticket(), listOf(existing), TicketSource.LINK)
        assertFalse(plain.needsLookAlikeConfirmation)

        val sameNet = TicketEnrolment.preview(ticket(net = "NET-HOME"), listOf(existing), TicketSource.LINK)
        assertEquals(listOf("Home"), sameNet.sameNetwork)
        assertTrue(sameNet.needsLookAlikeConfirmation)

        val sameName = TicketEnrolment.preview(ticket(name = " home "), listOf(existing), TicketSource.LINK)
        assertEquals(listOf("Home"), sameName.sameName)
        assertTrue(sameName.needsLookAlikeConfirmation)
    }

    @Test
    fun idsAreRandom() {
        val ids = (1..50).map { TicketEnrolment.randomProfileId() }.toSet()
        assertEquals(50, ids.size)
        assertTrue(ids.all { it.matches(Regex("[0-9a-f]{32}")) })
    }

    @Test
    fun ticketTextIsShownAsYipCoreShowsIt() {
        // The vectors yip-core's own display_safe is tested against.
        var dir: java.io.File? = java.io.File("").absoluteFile
        var file: java.io.File? = null
        while (dir != null && file == null) {
            val candidate = java.io.File(dir, "crates/yip-core/tests/data/display_safe_vectors.json")
            if (candidate.exists()) file = candidate
            dir = dir.parentFile
        }
        val vectors = org.json.JSONObject(file!!.readText()).getJSONArray("vectors")
        assertTrue(vectors.length() >= 10)
        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            assertEquals(v.getString("input"), v.getString("expected"), TicketEnrolment.displaySafe(v.getString("input")))
        }
    }

    @Test
    fun aNameWithLookAlikeLettersIsFlaggedAndNotTakenForTheSameName() {
        // Cyrillic "о" in "Hоme".
        val preview = TicketEnrolment.preview(ticket(name = "H\u043eme"), listOf(existing), TicketSource.LINK)
        assertTrue(TicketEnrolment.hasUnusualCharacters(preview.profile.name))
        assertFalse(TicketEnrolment.hasUnusualCharacters("Home"))
        assertEquals("H\\u{043e}me", TicketEnrolment.displaySafe(preview.profile.name))
    }

    @Test
    fun whitespaceAroundAStoredNetworkIdDoesNotHideTheSameNetwork() {
        val stored = existing.copy(networkId = " net-home ")
        val preview = TicketEnrolment.preview(ticket(net = "net-home"), listOf(stored), TicketSource.LINK)
        assertEquals(listOf("Home"), preview.sameNetwork)
    }

    @Test
    fun ticketsWithAnInvalidNetworkIdAreRefused() {
        val ok = QrTicketResult.Success(ticket(net = "sandbox-mesh"))
        assertEquals(ok, QrParser.validated(ok))
        for (bad in listOf(" net-1", "net-1 ", "net 1", "-net", "n\u0435t", "net\u202e1", "a".repeat(65), "")) {
            val result = QrParser.validated(QrTicketResult.Success(ticket(net = bad)))
            assertTrue(bad, result is QrTicketResult.Error)
        }
        assertTrue(TicketEnrolment.isValidNetworkId("e4f892a0e4f892a0e4f892a0e4f892a0"))
    }

    @Test
    fun aSecondLinkWhileAPreviewIsShownIsIgnoredAndOnlyTheShownOneIsAdded() {
        val gate = PendingLinkGate()
        val first = TicketEnrolment.preview(ticket(name = "First"), emptyList(), TicketSource.LINK)
        val second = TicketEnrolment.preview(ticket(name = "Second"), emptyList(), TicketSource.LINK)
        gate.show(first)
        assertTrue(gate.ignoreIfBusy())
        gate.show(second)
        assertEquals(first, gate.shown)
        assertEquals(PendingLinkGate.IGNORED, gate.notice)

        // Confirming something that is not on screen does nothing.
        assertNull(gate.take(second))
        assertEquals(first, gate.shown)
        assertEquals(first, gate.take(first))
        assertNull(gate.shown)
        assertNull(gate.notice)
        assertFalse(gate.ignoreIfBusy())
    }

    @Test
    fun linksAreIgnoredWhileTheQrPreviewIsOpen() {
        var qrOpen = true
        val gate = PendingLinkGate(otherPreviewOpen = { qrOpen })
        val link = TicketEnrolment.preview(ticket(), emptyList(), TicketSource.LINK)
        gate.show(link)
        assertNull("not shown over the QR preview", gate.shown)
        qrOpen = false
        gate.show(link)
        assertEquals(link, gate.shown)
    }
}
