package ajstrick81.morphe.patches.netflix.misc.security

import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.bytecodePatch
import ajstrick81.morphe.patches.netflix.shared.Constants
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction

// ─────────────────────────────────────────────────────────────────────────────
// Enable Netflix's internal Log.d/i/v output (RECON ONLY, default OFF).
//
// com.netflix.mediaclient.Log gates every d/i/v call on two static booleans
// (INotificationSideChannel = isLoggable, cancelAll) plus a level int. In
// release builds INotificationSideChannel stays false, so startup-flow logs
// ("Init service attempt", "serviceAttach", "gibbonStartup", ...) never reach
// logcat. This patch flips both booleans to true right after the <clinit>
// sput that assigns cancelAll, making the whole startup flow visible in
// logcat for emulator/device recon. Ungated Log.w/e variants are unaffected.
// ─────────────────────────────────────────────────────────────────────────────
@Suppress("unused")
val enableNetflixVerboseLogPatch = bytecodePatch(
    name = "Enable Netflix verbose log (recon)",
    description = "Forces Netflix Log d/i/v on so startup-flow logs reach logcat. Recon only.",
    default = false,
) {
    compatibleWith(Constants.COMPATIBILITY)

    execute {
        val clinit = LogClinitFingerprint.method
        val insns = clinit.implementation!!.instructions
        val cancelAllSput = insns.indices.lastOrNull { idx ->
            (insns[idx] as? ReferenceInstruction)?.reference?.toString()
                ?.contains("Log;->cancelAll:Z") == true
        } ?: throw IllegalStateException(
            "enableNetflixVerboseLogPatch: cancelAll sput not found in Log.<clinit>",
        )
        clinit.addInstructions(
            cancelAllSput + 1,
            "const/4 v0, 0x1\n" +
                "sput-boolean v0, Lcom/netflix/mediaclient/Log;->INotificationSideChannel:Z\n" +
                "sput-boolean v0, Lcom/netflix/mediaclient/Log;->cancelAll:Z",
        )
        println("enableNetflixVerboseLogPatch: Log gates forced on after sput index $cancelAllSput")
    }
}
