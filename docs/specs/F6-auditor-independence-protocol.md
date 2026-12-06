# 외부감사인 독립성 준수 및 1년 차 실증감사 검증 프로토콜
# External-Auditor Independence & Year-1 Substantive-Testing Protocol (Unlisted `<₩500B` Assets)

> **문서 성격 / Scope:** 비상장 `외감법인`(자산 `5,000억 원` 미만, 내부회계관리제도 비대상) 고객사·독립 비감사 PA 회계법인·외부감사인(심리실 포함) 공유용 `1`-페이지 표준 프로토콜 · **소개수수료 `₩0` · 무서명 초안 원칙 · 공급사 ITGC 비의존(Control Risk = Maximum) 실증절차 기준**

---

## 1. 법정 독립성 및 업무 경계 원칙 (Statutory Independence & Ethics Firewall)

| 원칙 (Principle) | 한국 법령·윤리기준 준수 사항 (Korean Law & Ethics Commitment) | English Summary |
| :--- | :--- | :--- |
| **1. 외부감사인·연결그룹 원천 배제**<br>*(Zero Own-Auditor Conflict)* | 착수 전 단계에서 고객사 및 **연결 지배·종속회사(`지배·종속회사`)의 현행 외부감사인**을 공시·감사계약서 기준으로 자동 스크리닝하여 시스템 전환·개시잔액 검증·PA 자문에서 100% 배제합니다(`공인회계사법 §§21(2)3, 33(2)`, `외감법 §§6(6), 42`). | Automated pre-engagement screening excludes the company's current external auditor and all consolidated parent/subsidiary auditors from any ERP migration or PA work (`CPA Act §§21, 33`; `External Audit Act §§6, 42`). |
| **2. 소개수수료 `₩0` · 직접 계약**<br>*(Zero Referral Fees · Direct PA)* | **소개수수료(`알선수수료`) 0원 · 매출배분 0원 · 독점 계약 없음 · 공급사 일괄 재판매(Bundled PA) 금지.** 고객사는 독립 비감사 회계법인(PA)과 직접 계약하고 보수 `100%`를 회계법인에 직접 지급합니다(`공인회계사윤리기준`). | `₩0` referral fee, `₩0` revenue share, no exclusivity, and no vendor-bundled PA resale. The client selects and pays an independent non-auditing accounting firm directly (`100%` kept by the PA firm). |
| **3. 세무대리·자금집행 원천 차단**<br>*(Zero Custody · Unsigned Drafts)* | 당사 소프트웨어는 **송금 실행·홈택스 직접 신고·공동인증서/OTP/법인인감 보관**을 일절 수행하지 않으며, 검증된 무서명 장부·세무조정 기초 조서·지급 파일만 생성합니다. 최종 검토·승인·신고·결산 확정은 고객사 재무책임자 및 고객사가 선임한 공인회계사·세무사가 수행합니다(`세무사법`). | Software never initiates bank wires, never files taxes, and never holds corporate certificates, OTPs, or seals—it outputs verified unsigned schedules and files for client executives and licensed CPAs/tax accountants to review and execute. |
| **4. 외부감사인 직접 열람권 보장**<br>*(Direct `외감법 §21` Access)* | 상업적·요금 분쟁 중에도 외부감사인 및 금융감독원의 직접 읽기 전용 DB 열람(`l0_auditor_readonly`, 공급사 중개 없음)과 야간 고객 백업 접근을 중단·지연할 수 없습니다. 읽기 전용 권한은 인사·임직원 고유식별·민감정보와 모든 쓰기·DDL을 DB 엔진 수준에서 물리 차단합니다. | Even during billing disputes, vendor cannot suspend external auditor/FSS direct read-only DB inspection (`External Audit Act §21`) or nightly customer exports; DB role controls physically block all writes and unrelated employee HR personal data. |

---

## 2. `ISAE 3402` 취득 전 1년 차 실증감사 브리지 (Honest Pre-`ISAE 3402` Substantive-Testing Protocol)

**원칙적 투명성 선언 (What We Explicitly Do NOT Claim):**
- **병행 운영(`Side-by-Side`) 단계만의 `ISAE 3402 Type II` 인증은 본원장(`Full-GL`) 통제 인증으로 유효하지 않으며, 이를 본원장 인증으로 주장하지 않습니다.** *(Side-by-side-only certification does not observe live GL close, inventory costing, or period-lock controls and is never represented as Full-GL assurance.)*
- **`합의된 절차(AUP, 관련업무기준 4400)`는 감사·검토 인증(Assurance)이 아니며 통제위험을 낮출 수 없습니다.** `AUP`는 개시잔액 대사 등 사실발견 확인에 한정해 선택적으로 사용하며, 1년 차 외부감사의 핵심은 **`통제위험 최대(Control Risk = Maximum)` 전제하의 100% 전수 실증감사(`K-GAAS 330, 402, 500, 505, 530`)**입니다.
- **전환 시점 원칙:** 12월 결산 재고 보유 `외감법인`의 본원장 전환은 `법인세법 시행령 §74` 총평균법 원가 일관성 보호를 위해 **`1월 1일` 회계연도 개시일 전환을 기본 원칙**으로 하며, 연중 전환은 외부감사인의 사전 서면 동의 및 무재고/명확한 기간 분리 조건하에서만 예외 검토합니다. 본원장 가동 이후 **`Full-GL 범위 ISAE 3402 Type I → 12월 31일 결산 기준 연속 Type II(브리지 레터 3개월 이내)`** 인증 로드맵을 이행합니다.

**공급사 ITGC에 0% 의존하는 외부감사인 오프라인 검증 절차 (4-Step Zero-Trust Substantive Protocol):**
1. **감사인 개인 PC 오프라인 전수 검증 (`verify_sw01_offline.py`):** 외부감사인은 공급사 서버를 신뢰하지 않고, 고객사 자체 저장소의 야간 내보내기 번들을 감사인 노트북(오프라인·외부 라이브러리 `0`개·`eval` 없음)에서 직접 검증합니다 → **전수 복식부기 차대 `₩0` 일치, 봉인 승인 로그 SHA-256 해시체인 무결성(누락·분기·말단 절단 `0`), 개시잔액 브리지 `₩0` 보존, AI 단독 `전결` `0`건 및 소급 결재 차단, 마감 후 수정분개·특수관계자 거래 전수 대사.**
2. **화이트박스 고객 맞춤 수식 검증 및 독립 재계산:** 대리점 리베이트·단가 연동 등 고객사 고유 계산 로직은 비개인정보 소스·수식 스냅샷으로 100% 공개되며, 오프라인 CLI가 해시 일치 검증과 정수 원화 독립 재계산을 자동 수행합니다.
3. **외부 원천증빙 전수 대사 및 `K-GAAS 505` 외부조회:** 국세청 홈택스 전자세금계산서·은행 원거래 원본 해시 매니페스트(`17`-채널 증빙 원장)와 부가세 포함(`VAT 포함`) 기준 `채권채무조회서`를 외부감사인 직접 회신 방식으로 집행합니다.
4. **개인정보 파기(`PIPA §21`)와 10년 장부 보존(`상법 §33`) 양립 확인:** 보유기간 만료 자유서술 메모 암호화키 파기 후에도 `파기확인서` 대조를 통해 무단 변조와 합법 파기를 구분하며, 모든 정수 원화 회계원장·승인자 직위 매핑은 10년간 100% 판독·재현됩니다.

---

## 3. 독립 비감사 PA 회계법인 전환 검토 체크리스트 (Non-Big-4 PA Migration & PBC Review Checklist)

*독립 비감사 회계법인(PA)이 본원장 전환 및 Q1 결산 PBC 확정 시 직접 점검·서명하는 10개 필수 항목 (`소개수수료 ₩0` · 고객사 직접 계약):*

| # | 점검 항목 (Review Gate) | PA 검증 기준 및 산출 증빙 (Objective Pass Evidence) | 확인 |
|---:|---|---| :---: |
| **1** | **독립성·연결그룹 사전 차단** | 대상 법인 및 연결 `지배·종속회사`의 현행 외부감사인 비해당 확인서 + 소개수수료 `₩0` 직접 PA 계약서 체결 | `[ ]` |
| **2** | **개시잔액 브리지(`₩0` 일치)** | 구 ERP 기말 시산표(`12/31`) ↔ 신규 원장 개시잔액(`1/1`) 계정별·거래처별 미결 채권/채무·기초 재고수량 `₩0` 및 `0`단위 일치 | `[ ]` |
| **3** | **합계잔액시산표·총계정원장 전수 일치** | 12개월 + 결산수정기간(`ADJ`) 전체 원장 분개 라인 차대 `₩0` 일치, 부동소수점 `0`건, 시산표↔원장↔보조부 `₩0` 대사 | `[ ]` |
| **4** | **부가세 포함 AR/AP 연령분석 및 조회서** | `외상매출금`/`외상매입금` 연령분석(`0–30 / 31–60 / 61–90 / 90일+`) 합계 ↔ GL 기말잔액 `₩0` 일치 + `채권채무조회서` 직접 발송 준비 | `[ ]` |
| **5** | **재고자산·매출원가(`법인세법 시행령 §74`)** | 회계연도 내 평가방법(`총평균법`/`선입선출법`) 고정 확인, 물량장부↔재무회계장부 및 기말 실사 감모 반영 대사 | `[ ]` |
| **6** | **유형자산·감가상각 롤포워드** | 기초 취득원가 + 당기 취득 - 처분 = 기말 원가, 기초 상각누계액 + 당기 감가상각비 = 기말 상각누계액 ↔ GL `₩0` 일치 | `[ ]` |
| **7** | **특수관계자 거래명세서(`상법 §398`)** | 지배·관계·임원특수관계 법인 거래 전수 추출, 건별 사전 `이사회 결의` 승인 기록 연계 및 기말 채권/채무 잔액 대사 | `[ ]` |
| **8** | **마감 후 수정·수기 분개 전수 검토(`K-GAAS 240`)** | 결산 마감 후 수정창구 분개, 역분개, 예외 승인, AI 초안 수기수정 내역 `100%` 검토 및 CFO 2FA 승인 원문 확인 | `[ ]` |
| **9** | **고객 맞춤 수식 화이트박스 검토** | 고객 고유 계산 규칙(현행 및 과거 아카이브 버전 포함) 수식 원문·해시·정수 원화 재계산 `₩0` 일치 및 개인정보 `0`건 확인 | `[ ]` |
| **10** | **오프라인 CLI 검증 & `PIPA §21` / `상법 §33` 점검** | 고객 저장소 번들 대상 `verify_sw01_offline.py` `9/9 PASS` (`0` defects), 파기확인서·법정보존잠금 정합성, 17-채널 원본 증빙 매니페스트 확인 | `[ ]` |

---
*고지 (World-Bound Legal & Audit Notice): 본 프로토콜의 법령 경계(`공인회계사법`, `외감법`, `세무사법`, `개인정보보호법 §21`, `상법 §33`) 및 1년 차 실증감사 수용 여부·감사보수 영향은 개별 고객사의 실제 외부감사인(`품질관리실`/`심리실`) 및 한국 법률·세무 자문 검토를 통해 최종 확정됩니다.*
