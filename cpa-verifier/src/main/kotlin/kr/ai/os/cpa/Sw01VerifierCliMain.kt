package kr.ai.os.cpa

import kr.ai.os.core.CanonicalJson
import java.io.PrintStream
import java.nio.file.Path
import kotlin.system.exitProcess

/**
 * Standalone offline CPA verification CLI entrypoint (zero DB, zero network, fail-closed exit codes).
 * Exit 0 strictly on PASS (0 defects); exit 1 on verification FAIL; exit 2 on invalid CLI arguments/I/O errors.
 */
object Sw01VerifierCliMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val code = runCli(args, System.out)
        exitProcess(code)
    }

    fun runCli(args: Array<String>, out: PrintStream): Int {
        val bundlePathStr = parseBundlePath(args)
        if (bundlePathStr == null) {
            val errJson = CanonicalJson.serialize(
                mapOf(
                    "verdict" to "ERROR",
                    "error_code" to "ERR_INVALID_CLI_ARGS",
                    "message" to "Usage: Sw01VerifierCliMain [--bundle] <sw01_bundle_dir>",
                ),
            )
            out.println(errJson)
            return 2
        }

        return try {
            val report = Sw01OfflineVerifier.verifyBundle(Path.of(bundlePathStr))
            out.println(CanonicalJson.serialize(report.toCanonicalMap()))
            if (report.isPass()) 0 else 1
        } catch (e: CpaVerifierError) {
            out.println(
                CanonicalJson.serialize(
                    mapOf(
                        "verdict" to "ERROR",
                        "error_code" to e.code,
                        "message" to e.message,
                    ),
                ),
            )
            2
        } catch (e: Exception) {
            out.println(
                CanonicalJson.serialize(
                    mapOf(
                        "verdict" to "ERROR",
                        "error_code" to "ERR_CLI_UNHANDLED",
                        "message" to (e.message ?: e.javaClass.simpleName),
                    ),
                ),
            )
            2
        }
    }

    private fun parseBundlePath(args: Array<String>): String? {
        if (args.isEmpty()) return null
        if (args.size == 1 && !args[0].startsWith("-")) return args[0]
        var i = 0
        var path: String? = null
        while (i < args.size) {
            when (args[i]) {
                "--bundle", "-b" -> {
                    if (i + 1 >= args.size) return null
                    path = args[i + 1]
                    i += 2
                }
                "--json" -> i++
                else -> {
                    if (args[i].startsWith("-") || path != null) return null
                    path = args[i]
                    i++
                }
            }
        }
        return path
    }
}
