package kr.ai.os.cpa

class CpaVerifierError(val code: String, override val message: String) : RuntimeException("$code: $message")

object CpaVerifierModule {
    const val MODULE_ID: String = ":cpa-verifier"
    const val SW01_EXPORT_SCHEMA_VERSION: String = "SW01_HARDENED_V2"
    const val HARDENED_SIG_ALG: String = "SHA256_CHAIN_V2_HARDENED"
    const val TX05A_MAX_ASSETS_EXCLUSIVE_KRW: Long = 500_000_000_000L
}
