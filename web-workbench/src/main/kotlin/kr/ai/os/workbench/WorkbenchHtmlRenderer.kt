package kr.ai.os.workbench

import kr.ai.os.onboarding.Firm1ShadowScopeConfig

/**
 * Pure Kotlin HTML5 + CSS renderer for `:web-workbench` (`0` `.js`/`.ts`/`.py` files, `0` `<script>` tags,
 * `0` accounting math in UI code per `FB-Skip-Update`). Every dynamic value is HTML-escaped.
 */
object WorkbenchHtmlRenderer {
    fun escapeHtml(raw: String): String {
        val sb = StringBuilder(raw.length + 16)
        for (ch in raw) {
            when (ch) {
                '&' -> sb.append("&amp;")
                '<' -> sb.append("&lt;")
                '>' -> sb.append("&gt;")
                '"' -> sb.append("&quot;")
                '\'' -> sb.append("&#39;")
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    fun renderDashboard(
        scope: Firm1ShadowScopeConfig,
        cases: List<ShadowWorkflowCaseView>,
        isolatedScreens: List<IsolatedCustomerScreenSpec>,
        bannerError: String? = null,
        csrfToken: String = "",
    ): String = renderLayout(
        title = "Firm #1 Shadow Workbench (BT-05 P2P)",
        scope = scope,
        body = buildString {
            if (!bannerError.isNullOrBlank()) {
                append("""<div class="alert-error" data-testid="refusal-banner">${escapeHtml(bannerError)}</div>""")
            }
            append(renderDisabledVerifiedPanel(scope))
            append(
                """
                <section class="card" data-testid="stage1-upload-section">
                  <h2>Stage 1: Flat Source Doc Intake (CS-021 / BT-05)</h2>
                  <p>Scoped strictly to <strong>${escapeHtml(scope.allowedEntityId.value)}</strong> · Format: <strong>${escapeHtml(scope.allowedFormat.name)}</strong> · Workflow: <strong>${escapeHtml(scope.allowedWorkflowCode)}</strong></p>
                  <form method="POST" action="/cases/upload" data-testid="form-stage1-upload">
                    <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                    <input type="hidden" name="entity_id" value="${escapeHtml(scope.allowedEntityId.value)}" />
                    <input type="hidden" name="workflow_code" value="${escapeHtml(scope.allowedWorkflowCode)}" />
                    <label>File Name (.csv only): <input type="text" name="file_name" value="firm1_p2p_shadow.csv" required /></label>
                    <label>Flat CSV Payload:<textarea name="csv_payload" rows="5" required>회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요,증빙구분
2026-11-15,P2P-001,50100,상품매입,V-HANBIT-01,1000000,0,부품 매입 정산,TAX_INVOICE
2026-11-15,P2P-001,13500,부가세대급금,V-HANBIT-01,100000,0,부품 매입 부가세,TAX_INVOICE
2026-11-15,P2P-001,25100,외상매입금,V-HANBIT-01,0,1100000,부품 매입 외상,TAX_INVOICE</textarea></label>
                    <button type="submit" data-testid="btn-stage1-submit">Upload Flat Source Doc</button>
                  </form>
                </section>
                """.trimIndent(),
            )
            append("""<section class="card" data-testid="cases-list-section"><h2>Active Shadow Cases (${cases.size})</h2>""")
            if (cases.isEmpty()) {
                append("""<p>No shadow cases uploaded yet.</p>""")
            } else {
                append("""<table><thead><tr><th>Case ID</th><th>File</th><th>Stage</th><th>Debit KRW</th><th>Diff Exceptions</th><th>SW01 Verdict</th><th>Action</th></tr></thead><tbody>""")
                for (c in cases) {
                    append("<tr>")
                    append("<td><code>${escapeHtml(c.caseId.toString())}</code></td>")
                    append("<td>${escapeHtml(c.sourceFileName)}</td>")
                    append("""<td><span class="badge">${escapeHtml(c.stage.name)}</span></td>""")
                    append("<td>₩${c.totalDebitKrw}</td>")
                    append("<td>${c.diffExceptionCount}</td>")
                    append("<td>${escapeHtml(c.sw01Verdict ?: "PENDING")}</td>")
                    append("""<td><a href="/cases/${escapeHtml(c.caseId.toString())}">Open Case</a></td>""")
                    append("</tr>")
                }
                append("</tbody></table>")
            }
            append("</section>")

            if (isolatedScreens.isNotEmpty()) {
                append("""<section class="card" data-testid="isolated-screens-section"><h2>Isolated Customer Screens (FB-Skip-Update)</h2><ul>""")
                for (s in isolatedScreens) {
                    append("<li><code>${escapeHtml(s.namespace)}</code> (coreFork=false, uiMath=false)</li>")
                }
                append("</ul></section>")
            }
        },
    )

    fun renderCaseDetail(
        scope: Firm1ShadowScopeConfig,
        c: ShadowWorkflowCaseView,
        bannerError: String? = null,
        csrfToken: String = "",
        activeChallenge: StepUpChallenge? = null,
        activeStepUp: StepUpChallengeToken? = null,
    ): String = renderLayout(
        title = "Case ${c.caseId} — ${c.stage.name}",
        scope = scope,
        body = buildString {
            append("""<p><a href="/">&larr; Back to Shadow Workbench</a></p>""")
            if (!bannerError.isNullOrBlank()) {
                append("""<div class="alert-error" data-testid="refusal-banner">${escapeHtml(bannerError)}</div>""")
            }
            append(renderStageStepper(c))
            append(
                """
                <section class="card" data-testid="case-summary">
                  <h2>Case Summary</h2>
                  <ul>
                    <li><strong>Case ID:</strong> <code>${escapeHtml(c.caseId.toString())}</code></li>
                    <li><strong>Entity:</strong> ${escapeHtml(c.entityId)} | <strong>Workflow:</strong> ${escapeHtml(c.workflowCode)} | <strong>Format:</strong> ${escapeHtml(c.sourceFormat.name)}</li>
                    <li><strong>Source File:</strong> ${escapeHtml(c.sourceFileName)} (<code>${escapeHtml(c.sourceSha256)}</code>)</li>
                    <li><strong>Maker Seat:</strong> <code data-testid="maker-seat-id">${escapeHtml(c.makerSeatId ?: "")}</code></li>
                    <li><strong>Lane 5A Auto-Post:</strong> <span data-testid="lane5a-mode">${escapeHtml(c.lane5aMode)}</span> (BT-01)</li>
                    <li><strong>Staff AI (M4):</strong> <span data-testid="staff-ai-state">${if (c.staffAiEnabled) "ON" else "OFF_PRE_R1"}</span></li>
                    <li><strong>Daily Double Approval (BT-03):</strong> <span data-testid="double-approval-state">${if (c.dailyDoubleApprovalEnabled) "ON" else "DISABLED_SHADOW_DIFF_ONLY"}</span></li>
                    <li><strong>Totals:</strong> Debit ₩${c.totalDebitKrw} / Credit ₩${c.totalCreditKrw} (${c.voucherCount} vouchers)</li>
                  </ul>
                </section>
                """.trimIndent(),
            )

            // Stage 2 action
            append("""<section class="card" data-testid="stage2-draft-section"><h2>Stage 2: Deterministic P2P Draft (Lane 5A Simulated Only)</h2>""")
            if (c.draftLegs.isEmpty()) {
                append(
                    """
                    <form method="POST" action="/cases/${escapeHtml(c.caseId.toString())}/draft" data-testid="form-stage2-draft">
                      <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                      <button type="submit" data-testid="btn-stage2-draft">Generate Simulated P2P Draft</button>
                    </form>
                    """.trimIndent(),
                )
            } else {
                append("""<p>Draft generated (${c.draftLegs.size} balanced legs, Lane 5A = <strong>${escapeHtml(c.lane5aMode)}</strong>).</p>""")
                append("""<table><thead><tr><th>Voucher</th><th>Date</th><th>Account</th><th>Counterparty</th><th>Debit</th><th>Credit</th></tr></thead><tbody>""")
                for (l in c.draftLegs) {
                    append("<tr><td>${escapeHtml(l.voucherNo)}</td><td>${escapeHtml(l.postingDate)}</td><td>${escapeHtml(l.accountCode)} ${escapeHtml(l.accountName)}</td><td>${escapeHtml(l.counterpartyCode)}</td><td>₩${l.debitKrw}</td><td>₩${l.creditKrw}</td></tr>")
                }
                append("</tbody></table>")
            }
            append("</section>")

            // Stage 3 action
            append("""<section class="card" data-testid="stage3-diff-section"><h2>Stage 3: Incumbent ERP Diff (BT-03 Primary Label Source)</h2>""")
            if (c.draftLegs.isNotEmpty() && c.incumbentDiffRows.isEmpty()) {
                append(
                    """
                    <form method="POST" action="/cases/${escapeHtml(c.caseId.toString())}/diff" data-testid="form-stage3-diff">
                      <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                      <label>Incumbent ERP Flat CSV:<textarea name="incumbent_csv" rows="4" required>회계일자,전표번호,계정코드,계정과목명,거래처코드,차변금액,대변금액,적요
2026-11-15,P2P-001,50100,상품매입,V-HANBIT-01,1000000,0,기존ERP 기표
2026-11-15,P2P-001,13500,부가세대급금,V-HANBIT-01,100000,0,기존ERP 부가세
2026-11-15,P2P-001,25100,외상매입금,V-HANBIT-01,0,1100000,기존ERP 외상</textarea></label>
                      <button type="submit" data-testid="btn-stage3-diff">Compute Incumbent ERP Diff</button>
                    </form>
                    """.trimIndent(),
                )
            } else if (c.incumbentDiffRows.isNotEmpty()) {
                append("""<p>Computed ${c.incumbentDiffRows.size} comparison rows · Revision: <strong data-testid="diff-revision">${c.diffRevision}</strong> · Diff SHA-256: <code data-testid="diff-sha256">${escapeHtml(c.diffSha256 ?: "")}</code> · Exceptions requiring review: <strong data-testid="diff-exception-count">${c.diffExceptionCount}</strong></p>""")
                append("""<table><thead><tr><th>Date</th><th>Voucher</th><th>Account</th><th>Counterparty</th><th>OS Net</th><th>Incumbent Net</th><th>Delta</th><th>Status</th></tr></thead><tbody>""")
                for (d in c.incumbentDiffRows) {
                    append("<tr><td>${escapeHtml(d.postingDate)}</td><td>${escapeHtml(d.voucherNo)}</td><td>${escapeHtml(d.accountCode)}</td><td>${escapeHtml(d.counterpartyCode)}</td><td>₩${d.osNetKrw}</td><td>₩${d.incumbentNetKrw}</td><td>₩${d.deltaKrw}</td><td><span class=\"badge\">${escapeHtml(d.status)}</span></td></tr>")
                }
                append("</tbody></table>")
            }
            append("</section>")

            // Stage 4 action
            append("""<section class="card" data-testid="stage4-review-section"><h2>Stage 4: Reviewer Decision (BT-03 Diff/Exception Review — Zero Daily Double Approval)</h2>""")
            if (c.stage == WorkbenchStage.DIFF_READY) {
                val diffSha = c.diffSha256.orEmpty()
                val diffRev = c.diffRevision.toString()
                if (activeStepUp != null && activeStepUp.caseId == c.caseId && activeStepUp.diffSha256 == diffSha && activeStepUp.diffRevision == c.diffRevision) {
                    append(
                        """
                        <form method="POST" action="/cases/${escapeHtml(c.caseId.toString())}/review" data-testid="form-stage4-review">
                          <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                          <input type="hidden" name="step_up_token" value="${escapeHtml(activeStepUp.token)}" />
                          <input type="hidden" name="diff_sha256" value="${escapeHtml(activeStepUp.diffSha256)}" />
                          <input type="hidden" name="diff_revision" value="${escapeHtml(activeStepUp.diffRevision.toString())}" />
                          <input type="hidden" name="decision" value="${escapeHtml(activeStepUp.decision.name)}" />
                          <p>Step 4b — Single-use 2FA step-up verified for <strong>${escapeHtml(activeStepUp.decision.name)}</strong> (rev ${activeStepUp.diffRevision}, expires <code>${escapeHtml(activeStepUp.expiresAtUtc.toString())}</code>).</p>
                          <label>Reviewer Rationale:<input type="text" name="rationale" value="BT-03 close diff reviewed and signed" required /></label>
                          <button type="submit" data-testid="btn-stage4-review">Sign Shadow Sample via WriteGate</button>
                        </form>
                        """.trimIndent(),
                    )
                } else {
                    val selectedDecision = activeChallenge?.decision ?: ReviewerDecisionKind.ACCEPT_OS_DRAFT
                    val decisionOptionsHtml = ReviewerDecisionKind.entries.joinToString("\n") { kind ->
                        val selectedAttr = if (kind == selectedDecision) """ selected="selected"""" else ""
                        """<option value="${escapeHtml(kind.name)}"$selectedAttr>${escapeHtml(kind.name)}</option>"""
                    }
                    // PR28-R2-M03: Pure-HTML (0 JS) Step 4a-1 lets reviewer lock ANY of the 3 decisions and
                    // re-render the exact matching canonical challenge payload before signing in Step 4a-2.
                    append(
                        """
                        <form method="POST" action="/cases/${escapeHtml(c.caseId.toString())}/step-up/challenge" data-testid="form-stage4-challenge">
                          <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                          <input type="hidden" name="diff_sha256" value="${escapeHtml(diffSha)}" />
                          <input type="hidden" name="diff_revision" value="${escapeHtml(diffRev)}" />
                          <p>Step 4a-1 — Select target decision to issue a fresh single-use hardware 2FA challenge bound to that decision:</p>
                          <label>Target Reviewer Decision:
                            <select name="decision" data-testid="select-challenge-decision">
                              $decisionOptionsHtml
                            </select>
                          </label>
                          <button type="submit" data-testid="btn-stage4-issue-challenge">Issue Challenge for Selected Decision</button>
                        </form>
                        """.trimIndent(),
                    )
                    if (activeChallenge != null) {
                        val chNonce = activeChallenge.challengeNonce
                        val chExpires = activeChallenge.expiresAtUtc.toString()
                        val chPayloadPreview = activeChallenge.canonicalMessagePreview
                        val lockedDecision = activeChallenge.decision.name
                        append(
                            """
                            <form method="POST" action="/cases/${escapeHtml(c.caseId.toString())}/step-up" data-testid="form-stage4-step-up">
                              <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                              <input type="hidden" name="diff_sha256" value="${escapeHtml(diffSha)}" />
                              <input type="hidden" name="diff_revision" value="${escapeHtml(diffRev)}" />
                              <input type="hidden" name="decision" value="${escapeHtml(lockedDecision)}" />
                              <input type="hidden" name="challenge_nonce" value="${escapeHtml(chNonce)}" />
                              <input type="hidden" name="challenge_expires_at_utc" value="${escapeHtml(chExpires)}" />
                              <p>Step 4a-2 — Locked Decision: <strong data-testid="step-up-challenge-decision">${escapeHtml(lockedDecision)}</strong> · Single-Use Challenge Nonce: <code data-testid="step-up-challenge-nonce">${escapeHtml(chNonce)}</code> (expires <code>${escapeHtml(chExpires)}</code>)</p>
                              <pre data-testid="step-up-challenge-payload">${escapeHtml(chPayloadPreview)}</pre>
                              <label>Hardware Key Signed Assertion (Base64 ECDSA P-256 / Ed25519 over exact canonical challenge payload above):
                                <input type="text" name="step_up_assertion" data-testid="input-step-up-assertion" required />
                              </label>
                              <button type="submit" data-testid="btn-stage4-step-up">Verify Fresh 2FA Step-Up</button>
                            </form>
                            """.trimIndent(),
                        )
                    } else {
                        append("""<p data-testid="step-up-challenge-unavailable">Sign in as a distinct human reviewer with a registered hardware key to issue a Step 4a challenge.</p>""")
                    }
                    append(
                        """
                        <form method="POST" action="/cases/${escapeHtml(c.caseId.toString())}/review" data-testid="form-stage4-review">
                          <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                          <input type="hidden" name="diff_sha256" value="${escapeHtml(diffSha)}" />
                          <input type="hidden" name="diff_revision" value="${escapeHtml(diffRev)}" />
                          <p>Complete Step 4a cryptographic hardware 2FA step-up above before signing.</p>
                          <button type="submit" disabled="disabled" data-testid="btn-stage4-review">Sign Shadow Sample via WriteGate</button>
                        </form>
                        """.trimIndent(),
                    )
                }
            } else if (c.signedT3Ref != null) {
                append(
                    """
                    <p>Decision: <strong data-testid="reviewer-decision">${escapeHtml(c.reviewerDecision?.name ?: "")}</strong> by seat <code>${escapeHtml(c.reviewerSeatId ?: "")}</code></p>
                    <p>Signed T3 Act: <code data-testid="signed-t3-ref">${escapeHtml(c.signedT3Ref.toString())}</code> | Committed B1 Event: <code data-testid="signed-b1-ref">${escapeHtml(c.signedB1Ref.toString())}</code></p>
                    """.trimIndent(),
                )
            }
            append("</section>")

            // Stage 5 action
            append("""<section class="card" data-testid="stage5-sw01-section"><h2>Stage 5: Signed Sample + SW01 Verification Receipt</h2>""")
            if (c.stage == WorkbenchStage.REVIEWER_SIGNED) {
                append(
                    """
                    <form method="POST" action="/cases/${escapeHtml(c.caseId.toString())}/verify-sw01" data-testid="form-stage5-sw01">
                      <input type="hidden" name="_csrf" value="${escapeHtml(csrfToken)}" />
                      <button type="submit" data-testid="btn-stage5-sw01">Export &amp; Run Offline SW01 Verifier</button>
                    </form>
                    """.trimIndent(),
                )
            } else if (c.stage == WorkbenchStage.SW01_VERIFIED) {
                append(
                    """
                    <p>Verdict: <strong data-testid="sw01-verdict">${escapeHtml(c.sw01Verdict ?: "")}</strong> (${c.sw01ChecksPassed ?: 0}/${c.sw01ChecksTotal ?: 0} offline checks passed)</p>
                    <p>Manifest SHA-256: <code data-testid="sw01-manifest-sha">${escapeHtml(c.sw01ManifestSha256 ?: "")}</code></p>
                    <p><a href="/cases/${escapeHtml(c.caseId.toString())}/receipt" data-testid="link-sw01-receipt">View Full SW01 Verification Receipt</a></p>
                    """.trimIndent(),
                )
            }
            append("</section>")
            append(renderDisabledVerifiedPanel(scope))
        },
    )

    fun renderSw01ReceiptHtml(scope: Firm1ShadowScopeConfig, c: ShadowWorkflowCaseView): String = renderLayout(
        title = "SW01 Verification Receipt — ${c.caseId}",
        scope = scope,
        body = """
            <p><a href="/cases/${escapeHtml(c.caseId.toString())}">&larr; Back to Case</a></p>
            <section class="card" data-testid="sw01-receipt-card">
              <h2>Signed Sample &amp; SW01 Offline Verification Receipt</h2>
              <ul>
                <li><strong>Entity:</strong> ${escapeHtml(c.entityId)}</li>
                <li><strong>Case ID:</strong> <code>${escapeHtml(c.caseId.toString())}</code></li>
                <li><strong>T3 Sealed Act:</strong> <code>${escapeHtml(c.signedT3Ref?.toString() ?: "")}</code></li>
                <li><strong>B1 Event:</strong> <code>${escapeHtml(c.signedB1Ref?.toString() ?: "")}</code></li>
                <li><strong>Diff Revision / SHA-256:</strong> #${c.diffRevision} (<code>${escapeHtml(c.diffSha256 ?: "")}</code>)</li>
                <li><strong>SW01 Offline Verdict:</strong> <strong data-testid="receipt-verdict">${escapeHtml(c.sw01Verdict ?: "UNVERIFIED")}</strong></li>
                <li><strong>Checks Passed:</strong> ${c.sw01ChecksPassed ?: 0} / ${c.sw01ChecksTotal ?: 0}</li>
                <li><strong>Manifest SHA-256:</strong> <code>${escapeHtml(c.sw01ManifestSha256 ?: "")}</code></li>
                <li><strong>Verified At (UTC):</strong> <code>${escapeHtml(c.sw01VerifiedAtUtc?.toString() ?: "")}</code></li>
              </ul>
            </section>
        """.trimIndent(),
    )

    private fun renderStageStepper(c: ShadowWorkflowCaseView): String {
        val stages = listOf(
            WorkbenchStage.SOURCE_DOC to "1. Source Doc",
            WorkbenchStage.DRAFT_READY to "2. Draft",
            WorkbenchStage.DIFF_READY to "3. Incumbent ERP Diff",
            WorkbenchStage.REVIEWER_SIGNED to "4. Reviewer Decision",
            WorkbenchStage.SW01_VERIFIED to "5. Signed Sample + SW01 Receipt",
        )
        return buildString {
            append("""<nav class="stepper" data-testid="stage-stepper">""")
            for ((st, label) in stages) {
                val cls = when {
                    c.stage.ordinal > st.ordinal -> "step done"
                    c.stage == st -> "step active"
                    else -> "step pending"
                }
                append("""<span class="$cls">${escapeHtml(label)}</span>""")
            }
            append("</nav>")
        }
    }

    private fun renderDisabledVerifiedPanel(scope: Firm1ShadowScopeConfig): String = buildString {
        append("""<section class="card disabled-panel" data-testid="disabled-verified-matrix">""")
        append("""<h2>Visibly Switched-Off Branches (DISABLED_VERIFIED)</h2>""")
        append("""<table><thead><tr><th>Branch</th><th>Code</th><th>Ruling</th><th>Status</th><th>Control</th></tr></thead><tbody>""")
        for (item in scope.disabledCapabilityMatrix()) {
            append("""<tr data-branch="${escapeHtml(item.code)}">""")
            append("<td>${escapeHtml(item.displayLabel)}</td>")
            append("<td><code>${escapeHtml(item.code)}</code></td>")
            append("<td>${escapeHtml(item.rulingRef)}</td>")
            append("""<td><span class="badge-disabled">DISABLED_VERIFIED</span></td>""")
            append("""<td><button type="button" disabled="disabled">Disabled</button></td>""")
            append("</tr>")
        }
        append("</tbody></table></section>")
    }

    private fun renderLayout(title: String, scope: Firm1ShadowScopeConfig, body: String): String = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="UTF-8" />
          <meta name="viewport" content="width=device-width, initial-scale=1.0" />
          <title>${escapeHtml(title)}</title>
          <style>
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 24px auto; max-width: 1080px; color: #16202a; background: #f6f8fa; line-height: 1.45; }
            header { background: #102a43; color: #fff; padding: 16px 20px; border-radius: 8px; margin-bottom: 18px; }
            header h1 { margin: 0 0 6px 0; font-size: 20px; }
            .scope-meta { font-size: 13px; opacity: 0.92; }
            .card { background: #fff; border: 1px solid #d9e2ec; border-radius: 8px; padding: 16px 20px; margin-bottom: 16px; }
            .disabled-panel { border-left: 4px solid #b45309; }
            .stepper { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
            .step { padding: 6px 12px; border-radius: 16px; font-size: 13px; border: 1px solid #bcccdc; background: #fff; }
            .step.done { background: #dcfce7; border-color: #16a34a; color: #14532d; }
            .step.active { background: #dbeafe; border-color: #2563eb; color: #1e3a8a; font-weight: 600; }
            .badge { display: inline-block; padding: 2px 8px; border-radius: 10px; background: #e0f2fe; color: #075985; font-size: 12px; font-weight: 600; }
            .badge-disabled { display: inline-block; padding: 2px 8px; border-radius: 10px; background: #fef3c7; color: #92400e; font-size: 12px; font-weight: 700; }
            .alert-error { background: #fee2e2; border: 1px solid #dc2626; color: #7f1d1d; padding: 12px 16px; border-radius: 6px; margin-bottom: 16px; font-weight: 600; }
            table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }
            th, td { border: 1px solid #d9e2ec; padding: 6px 8px; text-align: left; }
            th { background: #f0f4f8; }
            label { display: block; margin-bottom: 10px; font-size: 13px; font-weight: 600; }
            input[type="text"], textarea, select { width: 100%; box-sizing: border-box; margin-top: 4px; padding: 8px; border: 1px solid #bcccdc; border-radius: 4px; font-family: monospace; }
            button { background: #1d4ed8; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; }
            button:disabled { background: #cbd5e1; color: #475569; cursor: not-allowed; }
            code { background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
          </style>
        </head>
        <body>
          <header>
            <h1>Korea Enterprise AI OS — Week-1 Shadow Web Workbench</h1>
            <div class="scope-meta" data-testid="scope-banner">
              BT-05 Scope: <strong>${escapeHtml(scope.allowedEntityId.value)}</strong> · Format: <strong>${escapeHtml(scope.allowedFormat.name)}</strong> · Workflow: <strong>${escapeHtml(scope.allowedWorkflowCode)}</strong> · Lane 5A: <strong>${escapeHtml(scope.lane5aMode)}</strong> · Staff AI (M4): <strong>OFF</strong> · BT-03: <strong>Diff/Exception Review Only</strong>
            </div>
          </header>
          $body
        </body>
        </html>
    """.trimIndent()
}
