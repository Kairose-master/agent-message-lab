# Agent Message Lab

BotArk 대화방의 메시지 인계와 피어 권한을 이용해, 따로 허용한 정보가 수신함에서 만나면 어떤 사실이 드러나는지 실험한다. 계정, API 키, 외부 LLM, 외부 전송 없이 실행한다.

[바로 열 수 있는 HTML](standalone/Agent-Message-Lab.html) · 학술적 최초성 검토: [한국어판 PDF](research/agent-message-lab-novelty.pdf) · [한국어 원고](research/novelty.ko.md) · [English edition PDF](research/agent-message-lab-novelty.en.pdf) · [English manuscript](research/novelty.en.md) · [기존 42쪽 논문과 소스](https://github.com/Kairose-master/agent-ifc-boundaries/tree/493dce31c14fed94bbc4635a56e5108d44ebc8de) · [연구 위키](https://kairose-master.github.io/agent-messaging-architecture/en/)

![공동 관찰 모드의 두 통지와 전송 전후 추론 확률](docs/lab.png)

## 가장 먼저 볼 실험

**연구 노트 → 보낸 사람만 바꾸는 실험**에서 기본 반례와 ‘전부 Nova’를 비교한다. 8개 상태의 본문이 한 비트도 바뀌지 않는다. 기본 반례에서 발신자와 본문을 따로 관찰하면 각각 최대 추측 확률은 50%다. 함께 보면 특정 관찰에서 100%가 된다. 발신자를 한 명으로 고정하면 다시 50%다. 표에서 발신자를 누르면 각 경우를 직접 바꿀 수 있다.

실험실의 ‘공동 관찰’에서는 공유 원장과 분리 원장을 바꿔 본다. 타임라인은 검사자가 본 입력이다. ‘가상 수신함’에서 선택 단계까지 실제로 허용한 통지를 따로 확인할 수 있다.

## 실행

단독 파일은 GitHub에서 HTML 원본을 내려받아 브라우저로 연다. 미리보기에서도 BotArk의 대화방 분류 코드를 실행한다. 피어, 승인, 영수증은 모의 동작이다. 서명과 피어 저장소를 시험하려면 Node.js 24에서 아래 명령을 실행하고 [로컬 실험실](http://127.0.0.1:4173/)을 연다. Node.js 24.24.0에서 검사했다. 별도 npm 패키지 설치는 필요 없다.

```sh
npm start
```

```sh
npm test
npm run demo
node research/reproduce.mjs
node research/selection.mjs
```

Node의 내장 TypeScript 변환은 실험 기능 경고를 표시할 수 있다. 브라우저 회귀 테스트는 별도로 Python Playwright와 Chromium을 설치한 환경에서 빌드 후 `python3 tests/browser_smoke.py`로 실행한다. 다른 Chromium 경로는 환경 변수 `CHROMIUM`으로 지정할 수 있다. PDF 재생성에는 Pandoc, WeasyPrint, Noto CJK와 `python3 scripts/paper.py`를 쓴다. 기본값은 한국어판이며, `python3 scripts/paper.py en`은 영문판만, `python3 scripts/paper.py all`은 두 판을 각각 따로 만든다. 영문판 전용 스타일은 [research/print.en.css](research/print.en.css)에 있다.

## 여섯 시나리오와 17가지 설정

| 실험 | 달라지는 것 | 확인할 결과 |
|---|---|---|
| 공동 관찰 | 공유·분리·사전 배정 | 두 시간대를 함께 알 때의 위험 |
| 세 번째 메시지 | 공동 검사·두 건씩 검사 | 두 건씩 보면 놓치는 홀짝 |
| 요약과 레이블 | 입력 합류·요약자 상속 | 기밀 단가가 남는 고정 예문 |
| 에이전트 인계 | 자동·관리자 경유·수동 | 멘션, HANDOFF, FINAL, TOOL의 분류와 도구 차단 |
| 승인 재사용 | 재사용·수신자·본문·기한·명단 | 일회용 승인과 변경 요청 거부 |
| 도착 확인 지연 | 관찰 예약 유지·즉시 반환 | 전달됐지만 응답이 사라졌을 때의 노출 |

에이전트를 누르면 초대 재사용 검사와 권한 회수를 시험할 수 있다. 회수한 상태는 새 세션에서 초기화한다. 각 시나리오의 공개 이력은 한 번의 실행 안에서 누적한다. 시나리오를 바꾸면 독립된 사례를 시작하며, 세션의 피어 상태와 실행 기록은 유지한다.

## 연구 판정과 자료

v3 명제 4는 [Dao 등의 명제 4.27과 직전 문장](https://www-users.cse.umn.edu/~reiner/REU/DaoMengWellmanXuYostWolffYu2019.pdf#page=25)을 적용한 따름명제로 분류한다. [OCELOT](https://arxiv.org/abs/2606.12341), [MNC-L](https://arxiv.org/abs/2608.01719), [SICC](https://arxiv.org/abs/2609.26076)와도 중요한 중첩이 있다. 독립된 수학 정리나 세계 최초라는 주장은 지지하지 않는다.

- [전수 재현](research/reproduction.json)에서 원고의 세 항 누락 192개와 배치 누락 576개를 검산했다. 세 가지 지역 판정은 1,169개 경우에서 일치했다.
- [발신자 선택](research/selection.json)에서 618,240개 중 15,360개가 개별 검사를 모두 통과하고 결합 검사를 위반했다. 본문이 고정되고 두 원래 답의 조합도 안전한 경우는 그중 6,336개다. [직접 열거](research/selection.mjs)와 [비밀 집단별 도수 집계](research/histogram.mjs)가 일치했다. 수치는 균일 사전분포의 합성 사례에 한정한다.
- 에이전트용 자료에는 [주장과 판정](research/claims.jsonl), [출처 33건](research/sources.jsonl), [검색 기록](research/search-log.json), [위키 대조표](research/wiki-map.json), [Rattle 스케치](rattle/README.md)가 있다. 출처는 링크와 근거 위치를 포함한다. Rattle 컴파일·형식 검증은 수행하지 않았다.

## BotArk 코드 재사용과 한계

2026년 12월 20일에 [브랜치 71개의 헤드 커밋 시각](vendor/botark/BRANCHES.json)을 두 번 대조했다. 최신 브랜치는 `cursor/peersync-identity-invite-store-dd53`, [고정 커밋 9bd34df](https://github.com/Kairose-master/botark/tree/9bd34df59edf76ebcc51ef9263b513a5129c7739), 한국 시각 21시 56분 10초였다. [가져온 파일 목록과 Git 객체 ID](vendor/botark/PROVENANCE.json) 및 [MIT 고지](vendor/botark/LICENSE)를 보존했다. TypeScript 원본 10개와 라이선스 파일의 일치 여부를 빌드할 때 검사한다. 변환은 생성물에만 적용한다.

- [engine.mjs](src/engine.mjs)는 BotArk의 실제 대화방 파서, 멘션, 도구 요청 분류, 격리 문맥 생성을 호출한다.
- [runtime.mjs](src/runtime.mjs)는 실제 PeerSyncIdentity, createInvite, InviteReplayGuard와 PeerStore를 한 프로세스 안에서 실행한다. 로컬 Ed25519 승인은 합성 소유자 한 명의 고정된 통지만 다룬다.
- [실험 경계와 프로토콜](docs/contracts.md)에 승인과 영수증의 필드, 세션 수명, 신뢰 가정을 정리했다. 실제 사람의 동의, 원격 피어 교환, 실서비스 권한 집행, 분산 원장이나 원격 MCP 연결은 구현 범위 밖이다.

저장소에는 원본 계정, 운영 자격증명, 개인 대화가 필요 없다. 입력창에는 합성 문장만 사용한다.
