package kr.ai.os.slice

import kr.ai.os.core.ActorKind
import kr.ai.os.core.ActorRef
import kr.ai.os.core.DatabasePool
import kr.ai.os.core.EntityId
import kr.ai.os.core.LedgerLegInput
import kr.ai.os.core.MinorAmount
import kr.ai.os.core.PeriodId
import kr.ai.os.core.PgConfig
import kr.ai.os.core.SubmitBundle
import kr.ai.os.core.WriteGate
import java.io.File
import java.time.LocalDate
import java.util.UUID

/**
 * Child JVM entrypoint intentionally holding an uncommitted PostgreSQL 18 transaction
 * or an active outbox lease so integration tests can exercise genuine OS SIGKILL (kill -9).
 */
fun main(args: Array<String>) {
    require(args.size >= 5) {
        "Usage: SigkillWorkerMain <mode> <entityId> <bundleUuid> <period> <signalFile> [workerId]"
    }
    val mode = args[0]
    val entityId = EntityId(args[1])
    val bundleId = UUID.fromString(args[2])
    val period = PeriodId(args[3])
    val signalFile = File(args[4])
    val workerId = args.getOrNull(5) ?: "sigkill_worker"

    val cfg = PgConfig()
    val pool = DatabasePool.createPool(cfg, cfg.writerRole, cfg.writerPassword, "sigkill-child", maxPoolSize = 2)
    try {
        val gate = WriteGate(pool)
        when (mode) {
            "MID_COMMIT" -> {
                val actor = ActorRef(
                    actorKind = ActorKind.HUMAN,
                    actorId = "human:fin_staff_1",
                    seatId = "SEAT_FIN_STAFF",
                    personTokenId = "pers_fin_staff_1",
                    principalKeyId = "pkey_fin_staff_1",
                )
                val bundle = SubmitBundle(
                    bundleId = bundleId,
                    entityId = entityId,
                    actor = actor,
                    packId = "vendor.finance.v1",
                    moduleId = "FIN-AP",
                    recordType = "fin.sigkill_voucher",
                    occurredOn = LocalDate.of(2026, 11, 15),
                    attributedPeriod = period,
                    compartmentId = "FINANCE",
                    payload = mapOf("tag" to "sigkill_probe", "worker" to workerId),
                    freeTextSlots = mapOf("memo" to "중단 테스트 전표 $workerId"),
                    legs = listOf(
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "51100_COGS_PURCHASE", amount = MinorAmount(100_000L, "KRW", 0)),
                        LedgerLegInput(compartmentId = "FINANCE", accountOrBinId = "25100_ACCOUNTS_PAYABLE", amount = MinorAmount(-100_000L, "KRW", 0)),
                    ),
                )
                gate.submit(bundle) { _, _ ->
                    signalFile.writeText("READY_FOR_SIGKILL:${ProcessHandle.current().pid()}")
                    Thread.sleep(60_000)
                }
            }
            "MID_OUTBOX_LEASE" -> {
                val claimed = gate.outboxClaim(entityId, workerId, leaseTtlSeconds = 1L)
                requireNotNull(claimed) { "Expected queued outbox item for $entityId" }
                signalFile.writeText("CLAIMED:${claimed.outboxId}:${claimed.dispatchAttempts}:${ProcessHandle.current().pid()}")
                Thread.sleep(60_000)
            }
            else -> error("Unknown mode: $mode")
        }
    } finally {
        pool.close()
    }
}
