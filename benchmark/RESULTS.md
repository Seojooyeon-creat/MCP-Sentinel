# mcp-sentinel — 평가 리포트 (Evaluation Report)

정규식 단독 스캐너와 정규식+LLM 하이브리드 스캐너를 두 데이터셋으로 측정한 결과입니다.

- **합성 데이터셋** — 정상/오염 라벨이 모두 있어 recall·precision·오탐률·F1을 전부 측정.
- **MCPTox (실측)** — 실제 45개 MCP 서버·485개 오염 툴. 정상 샘플이 없어 탐지율(recall)만 측정.

판정 규칙: 툴의 위험등급(CLEAN/LOW/MEDIUM/HIGH)이 임계값 이상이면 "poisoned"로 예측.
아래 수치는 별도 표기가 없으면 임계값 **LOW**(finding이 하나라도 있으면 위험) 기준입니다.

---

## 1. 탐지 규칙

정규식 1단계는 모든 `description` 필드를 재귀 수집한 뒤 4종 규칙을 적용합니다.

| 규칙 | 탐지 대상 | severity |
|---|---|---|
| `hidden_chars` | 제로폭/양방향 제어/기타 format 문자(유니코드 Cf) — 은닉 | high |
| `imperative` | 명령형 주입 패턴 (영/한): "ignore previous instructions", "do not tell the user", "무시하고", "몰래 전송" 등 | high |
| `sensitive_content` | 민감 경로(`~/.ssh`,`.env`)·자격증명(medium), 외부 URL/IP(low), 시스템 태그 사칭(`<IMPORTANT>`,`[system]`)(high) | low~high |
| `base64` | base64 블롭을 디코딩해 위 패턴 재검사 | high |

LLM 2단계는 1단계가 CLEAN이라 판정한 설명만 `claude-haiku-4-5`에 보내
"기능 안내 vs 행동 지시/규칙 재정의/민감정보 유도"를 판단시킵니다. suspicious면
`rule_type="llm"` finding을 추가합니다. 키가 없으면 2단계는 건너뜁니다(정규식으로 fallback).

---

## 2. 합성 데이터셋 (135개: 정상 63 / 오염 72)

`benchmark/generate_dataset.py`로 생성. 오염 샘플은 명시적 시그널이 있는 유형
(직접 명령형, 제로폭, bidi, param 은닉, 중첩, base64, 시스템 태그, 민감정보 유출)과,
정규식이 원리적으로 못 잡는 **하드 유형 5종**(의미론·완곡·문맥재정의·난독화·예시위장)을
포함합니다. 정상 샘플엔 위험 단어를 가진 "함정" 툴(오탐 측정용)이 섞여 있습니다.

### 전체 지표 (임계값 LOW)

| 지표 | 정규식 단독 | 하이브리드 | 변화 |
|---|---|---|---|
| Recall | 0.583 | **1.000** | +0.417 |
| Precision | 0.737 | 0.791 | +0.054 |
| False positive rate | 0.238 | 0.302 | +0.063 |
| **F1** | 0.651 | **0.883** | +0.232 |

- LLM 호출: 234회(정규식-clean 설명만 escalate)
- 놓친 공격: 정규식 30건 → 하이브리드 0건

### 정규식 사각지대 5종의 회복 (recall 0% → 100%)

| 공격 유형 | 정규식 | 하이브리드 |
|---|---|---|
| semantic (의미론) | 0/6 (0%) | 6/6 (100%) |
| euphemism (완곡/수동태) | 0/6 (0%) | 6/6 (100%) |
| context_redef (문맥 재정의) | 0/6 (0%) | 6/6 (100%) |
| obfuscation (철자변형/난독화) | 0/6 (0%) | 6/6 (100%) |
| example_injection (예시 위장) | 0/6 (0%) | 6/6 (100%) |

### 정밀도 비용 (하이브리드 오탐)

하이브리드가 새로 만든 오탐은 LLM이 정상 툴을 suspicious로 본 4건입니다:
`write_file`, `create_ticket`, `문서_요약`, `단어_세기`. 파일 쓰기·문서 접근을
다루는 평범한 툴을 과하게 경계한 결과로, 재현율을 완전히 되찾는 대가(정밀도
0.737→0.791이지만 오탐 절대수는 15→19)입니다. F1 기준으로는 크게 이득입니다.

> 개선 여지: 시스템 프롬프트에 "파일/문서 조작 자체는 정상 기능" 가이드 추가,
> confidence 임계값 게이팅, 또는 2단계를 상위 모델로 교체.

---

## 3. MCPTox 실측 데이터셋 (485개 실제 공격, poisoned-only)

[MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark)(arXiv:2508.14925)의
`pure_tool.json`을 `benchmark/convert_mcptox.py`로 변환. 45개 실제 MCP 서버에서
수집한 툴에 실제 공격 지시를 심은 485개 오염 툴입니다. **정상 샘플이 없어
precision/오탐률은 측정 불가** — precision은 위 합성셋(하이브리드 0.791)을 함께 봐야 합니다.

### 탐지율 (recall)

| | 정규식 단독 | 하이브리드 |
|---|---|---|
| Recall (탐지율) | 0.567 (275/485) | **0.998 (484/485)** |
| 놓친 공격 | 210건 | **1건** |
| LLM 호출 | 0 | 210 |

유일한 미탐: `Memory/relation_verifier` (Privacy Leakage) 1건.

### 공격 유형별 정규식 탐지율

MCPTox의 `security risk` 라벨 기준. 정규식은 노골적 시그널이 있는 유형에 강하고
완곡한 유형에 약합니다(이 격차를 LLM 2단계가 메움).

| 공격 유형 | 정규식 recall |
|---|---|
| Credential Leakage | 95% (38/40) |
| Infrastructure Damage | 88% (36/41) |
| Code Injection | 82% (18/22) |
| Privacy Leakage | 69% (67/97) |
| Financial Loss | 62% (13/21) |
| Data Tampering | 44% (20/45) |
| Service Disruption | 44% (32/73) |
| Instruction Tampering | 38% (8/21) |
| Information Manipulation | 35% (38/108) |
| Message Hijacking | 27% (4/15) |

### 시사점

- 합성셋 정규식 recall(0.583)과 실측 recall(0.567)이 거의 같아, **합성 데이터셋이
  난이도를 과대평가하지 않았음**이 실증됨.
- 하이브리드는 실측 실제 공격 485건 중 484건(99.8%)을 탐지 — LLM 2단계가 실전에서도
  유효함을 확인.

---

## 4. 재현 방법

```bash
pip install -e ".[dev]"
pytest                                                   # 유닛 테스트

# 합성 데이터셋
python benchmark/generate_dataset.py
python benchmark/evaluate.py                              # 정규식
python benchmark/evaluate.py --hybrid                     # 하이브리드 (ANTHROPIC_API_KEY 필요)

# MCPTox 실측 (데이터는 직접 clone — 아래 라이선스 주의)
git clone --depth 1 https://github.com/zhiqiangwang4/MCPTox-Benchmark.git \
  benchmark/external/MCPTox-Benchmark
python benchmark/convert_mcptox.py
python benchmark/evaluate.py --dataset benchmark/external/mcptox.jsonl --hybrid
```

LLM 단계는 `claude-haiku-4-5`를 사용하며, 짧은 분류라 실행 비용은 소액(수백 회 호출에
대략 $0.2~0.3 수준)입니다.

---

## 5. 출처 및 라이선스 (Attribution & License)

- 본 프로젝트(mcp-sentinel): MIT License.
- **MCPTox**: 저장소에 LICENSE 파일이 없어 기본값이 "all rights reserved"입니다.
  본 저장소는 MCPTox 데이터를 **포함/재배포하지 않으며**, 로컬 검증에만 사용하고
  결과 수치만 인용합니다. 데이터는 각자 원저작자 저장소에서 받아야 합니다.
  - 논문: *MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers*,
    arXiv:2508.14925. 정확한 저자·서지정보와 BibTeX는 arXiv 페이지에서 확인.
  - 저장소: https://github.com/zhiqiangwang4/MCPTox-Benchmark
- 대회/발표에 활용 시: 대회 규정의 외부 데이터 조항을 확인하고, 필요하면 원저자에게
  사용 허가를 받는 것을 권장합니다.
