# 에이전트 메시지의 공동 관찰과 발신자 선택

**학술적 최초성 검토 및 재현 연구**　·　Agent Message Lab　·　2026년 12월 20일

## 초록

두 에이전트가 각각 내놓을 수 있는 답이 안전할 때, 둘 중 누가 답할지 정하는 방법까지 안전한가. 이 질문으로 [선행 원고 v3](https://github.com/Kairose-master/agent-ifc-boundaries/tree/493dce31c14fed94bbc4635a56e5108d44ebc8de)의 공개 계획, 단절 시 배정, 외부 동작의 집행 주장을 다시 검토했다. **명제 4의 독립된 수학적 최초성 주장은 철회한다.** 최소 금지 집합이 경계를 넘지 않는 조건은 단체 복합체의 조인 분해에 관한 기존 사실에서 직접 도출된다 [R01]. 서로 다른 수신자가 축적한 정보로 비밀을 추론하는 문제에도 직접적인 선행 연구가 있다 [R02, S61].

추가 실험에서는 가능한 상태 8개와 결정적 발신자 선택 규칙을 고정했다. 618,240개 조합 중 15,360개에서 발신자만 따로 보거나 본문만 따로 보면 보호 기준을 통과했지만 둘을 함께 보면 위반했다. 이 중 6,336개에서는 원래 두 답을 동시에 관찰해도 안전했고, 매번 같은 한 에이전트가 보낸 경우와 본문까지 모든 상태에서 같았다. 이 수치는 정해진 유한 모형의 전수 집계다. 실제 에이전트 트래픽의 유출률을 추정하지 않는다.

## 판정 요약

| 검토한 주장 | 판정 | 근거 |
|---|---|---|
| 에이전트 간 누적 추론 통제 | 선행 연구 확인 | OCELOT, MNC-L, Patil 등 |
| 명제 2·3의 안전성 원리 | 기존 성질의 적용 | 분할의 세분화, 조건부 평균, 귀납 |
| 명제 4의 필요충분조건 | 기존 결과의 따름명제 | Dao 등, 명제 4.27과 직전 문장 |
| 원고의 192개와 576개 | 재현 성공 | 두 값은 같은 관찰 충돌에서 도출 |
| 계획과 실행기 결합 | 시스템 기여 후보 | 기존 메커니즘과 실험 단위를 구분 |
| 발신자만 바꾸는 실험 | 추가 검증 후보 | 다른 집계법으로 15,360개 재확인 |

> **권고**　논문의 중심을 ‘어떤 실행 기록을 한 관찰로 묶어야 정책이 유지되는가’에 둔다. 전 세계 최초라는 결론을 내릴 근거는 확보하지 못했다.

<!-- page -->

# 1　어디까지 알려진 설계인가

검토 대상은 v3의 명제 1–4와 기계 판독용 주장 J01–J08, P01–P07이다. 문헌에 이름이 다른 동일한 아이디어가 있는지 확인하기 위해 보호 대상, 관찰자, 판정 시점, 실패 시 보존하는 상태를 비교했다. 저자의 위키는 질문을 찾는 지도로 썼다. 그 안에 인용된 논문 전체를 읽었다고 세지 않았다 [S53].

## 1.1　네 가지 집행 경계

| 경계 | 확인한 선례 | 이 연구에서 실험할 차이 |
|---|---|---|
| 소유자와 승인 | 무엇을 누가 어디서 언제 공개할지, 소유자별 정책, 거래 단위 확인 절차가 이미 있다 [S01, S02, S08]. | 서명한 요청이 같은 방의 최신 권한과 같은 관찰 예약에 연결되는가. |
| 요약과 파생물 | CaMeL은 의존성과 도구 실행을 통제하고 FIDES는 레이블과 정책으로 정보 흐름을 제한한다 [S19, S20]. | 요약에도 남은 사실을 다른 방의 승인된 답과 함께 볼 때 비밀을 복원하는가. |
| 독립된 이력 | 시스템 수준 수집과 보호된 감사 기록은 각각 별도의 계보가 있다 [S25, S28]. | 실제 도착과 확인 응답이 다를 때 어느 상태를 공개 이력에 남기는가. |
| 도구 권한 | 혼동된 대리인과 제한 위임은 기존 문제다. MCP의 접근 토큰 검사도 선행한다 [S32, S34, S37]. | 도구가 확인한 발신자와 본문을 같은 관찰자가 함께 볼 수 있는가. |

## 1.2　승인과 공개의 구분

카탈로그에 있는 답 하나를 보낼 권한과 수신자가 지금까지 본 모든 답을 결합해도 되는지는 서로 다른 판정이다. SecureClaw는 보호된 값을 실행 경계에서 관리하고, 검토한 요청과 실제 쓰기를 연결한다 [R04]. 따라서 요청 고정과 신뢰 실행기를 결합했다는 사실만으로 신규성을 주장할 수 없다.

위키 8장의 신원·초대·피어 저장소와 이후 단계에 해당하는 전송 설계도 구분했다. 랩은 BotArk의 해당 TypeScript 코드를 고정해 직접 호출한다. 실제 상대 장치의 인증, 권한 있는 외부 발송, 서로 독립된 기관의 감사는 실험하지 않았다.

판정의 기준은 명제의 논리적 내용이다. 기존 정리에서 바로 도출되는 결과와 기존 시스템에서 문제만 먼저 제기된 경우를 구분했다. 가정이 다른 실험의 성능 수치를 나란히 두고 우열을 추론하지 않았다.

<!-- page -->

# 2　가장 가까운 연구와 판정 단위

## 2.1　누적 추론과 후보 선택

| 연구 | 본문에서 확인한 중첩 | 차이를 검증할 지점 |
|---|---|---|
| OCELOT [R02] | 여러 수신자의 공모, 누적 추론 위험, 검증기와 원장까지 다룬다. | 보정한 연산 비용으로 예산을 관리한다. v3은 유한 함수의 모든 관찰 결과를 직접 센다. |
| MNC-L [R03] | 공개 범위와 과거 대화에 따라 후보를 평가하고 누적 비용을 제한한다. | 식 9–10은 채택된 공개의 실현 비용을 기록한다. v3은 값을 읽기 전에 함수 전체를 예약한다. |
| SICC [S62] | 허용된 내용을 전달하는 표현의 선택 자체가 추가 정보를 드러낼 수 있다. | 선택 불변성은 강한 조건이다. 이 랩은 특정 비밀과 사전분포에 한정해 발신자 선택의 영향을 센다. |
| Patil 등 [S61], Asif 등 [R05] | 여러 답의 결합과 순차적 정보 유출량을 이미 분석한다. | 특정 관찰 결과별 추측 확률을 평균 정보량이나 벤치마크 성공률과 직접 비교할 수 없다. |
| Biskup [R07], Mardziel 등 [S64], ANOSY [R06] | 과거 질의의 지식, 가능한 출력의 검사, 반복 공개의 추적에 선례가 있다. | 정적 후보의 동시 선택과 전달 불명 상태를 유지할 비용을 같은 실험에서 비교할 필요가 있다. |

## 2.2　명제 2와 3의 지위

공개 결과가 필수 답을 정확히 복원하면 그 결과가 만드는 분할은 필수 답의 분할보다 세밀하다 [S65]. 거친 셀에서 특정 비밀값의 확률이 상한을 넘으면, 세부 셀 하나 이상에서도 그 값의 확률이 상한을 넘는다. 거친 확률이 세부 확률의 가중평균이기 때문이다. 따라서 무손실 재표현의 한계인 명제 2는 분할의 성질을 적용한 결과다.

명제 3은 매 단계에서 전체 예약을 직렬로 재검사한다는 가정 아래의 귀납이다. 실제 기록이 예약 관찰의 함수이거나 그 관찰을 조건으로 비밀과 독립인 경우에 성립한다. 비밀을 보고 취소한 사실이나 다른 발신자를 선택한 사실이 새로 보이면 전제가 달라진다. 응답 거절도 정보를 줄 수 있다는 선례가 있다 [S63].

**남은 질문.** 같은 시간에 두 업무가 도착했을 때 순서대로 하나씩 심사하는 방식과 공개 함수를 미리 묶어 선택하는 방식의 효용 차이는 실험할 수 있다. v3의 가치 5 대 6은 차이가 생기는 한 예다. 최적화 문제를 완전 탐색했다는 사실만으로 알고리즘의 독창성을 뒷받침할 수 없다.

<!-- page -->

# 3　명제 4의 수학적 선행성

## 3.1　원고의 주장을 기존 용어로 번역하기

안전한 공통 이력 H, 보조지식, 관찰 집단, 양의 질량을 갖는 유한한 상태들을 고정한다. 실제 후보 함수의 유한 집합을 V라 하고, 모든 집단과 모든 비어 있지 않은 관찰 셀에서 각각의 비밀값에 대한 사후확률이 상한 이하인 집합을 허용한다. 후보별 복원 가능성과 한 업무에 최대 한 표현이라는 제약도 부과한다.

허용 집합족 K는 부분집합에 대해 닫혀 있다. 후보를 지우면 관찰 셀이 합쳐져도 확률의 상한은 유지된다. 혼자서도 불허인 후보는 먼저 제외해도 된다. 남은 K는 추상 단체 복합체이고, 최소 금지 집합은 최소 비면(minimal nonface)이다.

## 3.2　두 지역으로 나누는 경우

V를 서로 겹치지 않는 A와 B로 나누자. K(A)와 K(B)는 각 지역 안에서만 고른 허용 집합들의 모음이다. 모든 지역 선택을 합쳐 얻는 집합족을 조인으로 표현한다.

~~~text
K(A) ∗ K(B) = { X ∪ Y | X ∈ K(A), Y ∈ K(B) }
K ⊆ K(A) ∗ K(B)
지역별 허용 선택의 합집합이 항상 허용됨  ⇔  K = K(A) ∗ K(B)
~~~

첫 포함은 하향 폐쇄성에서 나온다. 조인의 최소 비면들은 두 인자의 최소 비면들을 합친 것이다. 이 사실은 Dao 등의 논문에서 명제 4.27 직전과 명제의 식에 명시돼 있다 [R01]. 따라서 등식이면 경계를 넘는 최소 비면이 없다. 역으로 모든 최소 비면이 한 지역 안에만 있다면, 각 지역에서 허용한 선택의 합집합은 어느 최소 비면도 포함할 수 없다. 유한 집합족이므로 그 합집합은 K에 속한다. 여러 지역도 같은 논리를 반복한다.

## 3.3　검산과 적용 한계

후보 4개 위의 비어 있지 않은 하향 폐쇄 집합족 167개와 각 7가지 두 지역 분할을 검사했다. 직접 합집합 검사, 조인 등식, 교차 최소 비면 검사가 **1,169건 전부 일치**했다. 227건에서 독립 운영이 가능했다. 단독 불허 후보를 포함한 원래 네 위치를 기준으로 세었다. 이 계산은 번역을 검산한다. 일반 증명은 위의 두 포함 관계에 있다.

<!-- page -->

# 4　기존 전수 실험의 독립 재현

## 4.1　왜 192와 576이 함께 나오는가

균일한 8개 상태를 세 비트로 쓰고, 합의 홀짝을 비밀로 둔다. 안전하다는 말은 관찰 가능한 모든 결과에서 두 비밀값의 확률이 각각 1/2임을 뜻한다. 이진 함수는 256개다. 두 비밀 집단에서 같은 수의 1을 내는 함수는 네 개 중 k개를 고르는 경우의 수를 제곱해 k = 0부터 4까지 합한 70개다.

| 열거 단위 | 전체 | 두 항 검사 통과 | 정확한 검사 통과 | 잘못 허용 |
|---|---:|---:|---:|---:|
| 서로 다른 함수 3개 | 54,740 | 9,928 | 9,736 | 192 |
| 한쪽에 하나, 반대쪽에 둘 | 164,220 | 49,824 | 49,248 | 576 |

첫 행은 세 답을 **모두 공개**할 수 있는가를 묻는다. 둘째 행은 **지역에서 허용된 모든 선택**을 합쳐도 되는가를 묻는다. 예를 들어 한 지역 안에만 금지된 두 함수가 있다면 현지에서 둘을 함께 고르지 못한다. 이 때문에 각 열의 수를 일괄적으로 세 배 하면 안 된다.

두 비밀 집단의 2 × 2 × 2 출력 도수표를 빼면, 모든 두 항 주변합이 같을 때 차이의 부호가 이웃 칸마다 교대한다 [R11]. 각 집단은 네 상태뿐이다. 차이가 0이 아니라면 양의 네 칸과 음의 네 칸의 절댓값이 모두 1이다. 부호 배정 두 가지에 네 상태의 순열을 각각 곱하고 열의 순서를 제거하면 **2 × (4!)² / 3! = 192**다. 각 순수 세 항 충돌은 세 배치 모두에서 두 지역에 걸치므로 576 = 3 × 192다.

## 4.2　독립 운영과 재시도의 선례

I-confluence은 독립적 변경의 병합과 불변식을 연결한다 [S66]. 충돌 하이퍼그래프, 정보의 연관을 감추는 분할, 수치 권리의 사전 배정에도 선례가 있다 [R08, R09, S67]. 재시도 중복 방지와 완료 기록도 알려져 있다 [R10]. v3이 덧붙인 질문은 한 요청의 실행 여부를 모를 때 이후의 다른 공개를 제한해야 하는가이다. 가능한 노출 이력을 유지하는 비용은 별도로 측정해야 한다.

<!-- page -->

# 5　추가 실험 · 본문을 고정하고 발신자만 바꾸기

## 5.1　같은 답을 받았는데 비밀을 알아내는 경우

세 지점의 오전·오후를 x, y, z로 적는다. 0은 오전, 1은 오후다. 각 상태는 같은 확률로 일어난다. 비밀 S는 세 값의 합의 홀짝이다. Nova는 x만, Echo는 y만 보낼 수 있다. 두 답을 모두 보더라도 z를 모르므로 S를 맞힐 확률은 1/2이다.

이제 전체 상태를 아는 배정기가 001과 110에서만 Echo를 선택하고 나머지 상태에서는 Nova를 선택한다고 하자. 두 예외에서 x = y이므로 **어느 상태에서도 전송 본문은 바뀌지 않는다.** 발신자 변경은 이 두 상태에만 발생한다.

| 발신자 | 본문 | 가능한 상태 | 짝수와 홀수 건수 | 최대 추측 확률 |
|---|---|---|---|---:|
| Nova | 0 | 000, 010, 011 | 2 대 1 | 2/3 |
| Nova | 1 | 100, 101, 111 | 1 대 2 | 2/3 |
| Echo | 0 | 001 | 0 대 1 | 1 |
| Echo | 1 | 110 | 1 대 0 | 1 |

Echo가 보냈다는 사실만으로는 두 가능성이 남는다. 본문만 보면 네 가능성이 남는다. 두 관찰을 연결하면 Echo의 두 경우에는 비밀이 확정된다. 표에서 가장 큰 확률은 1이고, 각 관찰의 발생 확률로 가중한 최적 추측 성공률은 6/8이다. 두 수치는 서로 다른 질문에 답한다.

## 5.2　어느 가정이 바뀌었는가

배정기는 x와 y가 같을 때도 z를 보고 선택을 바꿀 수 있다. 원고의 사전 계획은 이런 추가 정보를 읽는 선택을 허용하지 않는다. 따라서 위 예는 명제 3의 적용 범위 밖이다. 관찰 모형이 불완전할 때 생기는 문제를 보여 준다. 배정기가 x, y 및 독립적인 공개 난수만 읽는다면 이미 안전한 두 답의 후처리로 환원돼 이 사례는 성립하지 않는다.

정보원의 결합, 보이는 선택과 보이지 않는 선택, 스케줄러가 유출량을 바꾸는 현상은 알려져 있다 [R12–R14]. 여기서 비교할 것은 전송 본문을 모든 상태에서 고정한 채 출처의 관측 가능성만 바꾸는 대조 실험이다.

<!-- page -->

# 6　전수 집계와 독립 검산

## 6.1　어떤 경우를 몇 번 세었는가

앞서 구한 안전한 이진 함수 70개에서 서로 다른 두 개를 순서 없이 골랐다. 번호가 작은 함수를 왼쪽에 놓고, 각 상태마다 어느 쪽을 선택할지 정하는 256개 결정 규칙을 붙였다. 따라서 전체는 2,415 × 256 = 618,240이다. T는 발신자, B는 선택된 본문이다. 표의 각 수는 함수 쌍과 규칙을 합친 개수다.

| 통과 조건 또는 실패 조건 | 경우의 수 |
|---|---:|
| T만 공개해도 안전 | 169,050 |
| B만 공개해도 안전 | 239,890 |
| (T, B)를 공개해도 안전 | 52,470 |
| B는 안전하지만 (T, B)는 위험 | 187,420 |
| T와 B가 각각 안전하지만 (T, B)는 위험 | **15,360** |
| 바로 위 조건과 함께 B가 한 원래 함수에 모든 상태에서 일치 | 10,176 |
| 바로 위 조건과 함께 두 원래 함수를 동시에 관찰해도 안전 | **6,336** |

각각의 검사를 둘 다 통과한 조합은 67,830개다. 이 분모를 쓰면 15,360 / 67,830이고, 전체 분모를 쓰면 15,360 / 618,240이다. 어느 쪽도 실제 사용자나 모델의 오류 확률이 아니다. 번호가 다른 함수를 같은 의미의 대칭으로 묶지 않았다.

## 6.2　다른 방법으로 세기

비밀값별 네 상태에 두 함수의 출력과 발신자 비트를 배정하는 방법은 8⁴ = 4,096개다. 두 함수, 발신자, 본문 각각에서 1이 나온 횟수 네 개를 키로 묶는다. 크기 n인 같은 묶음의 두 배정을 짝지으면 네 주변분포가 같다. 이때 발신자와 본문이 모두 1인 횟수 j까지 같으면 2 × 2 결합표 전체가 같다. 각 j의 빈도를 n(j)라 하면 묶음마다 n² − Σ n(j)²를 더하면 된다.

순서 있는 함수 쌍에서 32,904개가 남는다. 두 함수를 동일하게 제한해 다시 계산한 2,184개를 빼고 순서를 없애면 **(32,904 − 2,184) / 2 = 15,360**이다.

본문이 왼쪽 함수와 항상 같은 배정만 남기면, 서로 다른 두 함수 중 일치하는 쪽이 하나로 정해진다. 이때는 두 함수가 같은 경우만 빼고 2로 나누지 않는다. 10,176개가 남는다. 두 원래 함수가 모두 1인 횟수까지 키에 추가해 결합표도 일치시키면 6,336개다. 두 결과도 직접 열거와 일치했다.

<!-- page -->

# 7　발신자 선택을 검사하는 조건

## 7.1　두 전송 경로에 한정한 따름정리

균일한 유한 상태, 빈도가 같은 두 비밀값, 각각 단독으로 안전한 결정적 응답 함수 A와 B를 가정한다. 허용 기준은 모든 관찰 결과에서 비밀값의 확률이 1/2씩인 것이다. 두 함수의 출력값을 양쪽 꼭짓점으로 두고, 상태 w마다 A(w)와 B(w)를 잇는 간선을 하나 만든다. 출력값이 같아도 양쪽 꼭짓점은 구별한다. S(w)가 0이면 왼쪽에서 오른쪽, 1이면 그 반대로 방향을 정한다. 평행 간선도 개별 상태로 보존한다.

**판정.** 발신자와 본문을 함께 관찰해도 안전할 필요충분조건은 왼쪽 발신자를 선택한 간선들만 남겼을 때 각 꼭짓점의 들어오는 간선 수와 나가는 간선 수가 같은 것이다.

**증명.** 모든 간선에서의 균형은 A와 B 각각의 단독 안전성이다. 왼쪽을 선택한 간선의 왼쪽 끝에서 균형이 맞는 조건은 관찰 (왼쪽, a)의 각 셀이 안전한 조건이다. 오른쪽에서 관찰 (오른쪽, b)에 해당하는 것은 선택하지 않은 간선들이다. 전체가 이미 균형을 이루므로 나머지가 균형인 것과 선택한 쪽이 균형인 것은 동치다. 비어 있는 관찰 셀은 검사하지 않는다. □

이 조건은 표준 순환 흐름의 균형이며 순환 분해에 선행 결과가 있다 [R15]. 여덟 상태의 618,240건에서 결합표와 간선 균형 판정의 불일치는 0건이었다. 비균일 분포, 여러 비밀, 누적 관찰, 1/2을 넘는 상한이나 실제 자연어에서 그대로 쓸 수 있다는 주장은 하지 않는다.

## 7.2　구현으로 옮길 때

전송 전 검사에는 발신자, 수신자, 방, 응답 유무, 본문을 수신자가 실제로 연결할 수 있는 형태로 넣는다. 거절과 지연도 관측된다면 후보 함수에 포함한다. 외부 공개용 화면에서 원문을 숨겨도 검색 색인과 감사 메타데이터가 같은 키로 연결될 수 있다. 감사 기록을 읽는 운영자도 별도 관찰 집단으로 심사해야 한다.

**적용 예.** 랩의 실행 기록에는 시나리오, 판정, 실행 식별자와 순서가 남는다. 본문과 피어 이름이 없어도 같은 실행의 두 이벤트를 연결할 수 있다. 검증자가 보관할 고정점과 기록의 독자 집합은 별도 정책으로 정해야 한다. 로컬 키와 기록을 함께 교체할 수 있는 운영자를 상대로는 현재의 서명만으로 이력을 증명할 수 없다.

<!-- page -->

# 8　최초성에 대한 결론과 검증 범위

## 8.1　논문에서 사용할 수 있는 표현

> 본 연구는 정해진 유한 메시지 환경에서 발신자 선택과 본문을 함께 관찰할 때 발생하는 정책 위반을 계수한다. 본문이 모든 상태에서 동일하게 유지되는 대조군을 분리하고, 지역별 승인과 전송 결과의 불확실성이 결합되는 사례를 재현 가능한 실험으로 제공한다.

금지할 주장도 구체적이다. ‘최초의 공동 관찰 기반 IFC’, ‘첫 누적 추론 통제’, ‘새로운 조인 분해 정리’, ‘최초의 서명 승인 실행기’는 비교 문헌으로 방어할 수 없다. 동일한 15,360개 및 6,336개의 집계를 이번 표본에서는 찾지 못했다. 수치 검색은 동등한 정리나 다른 이름으로 표현된 모형을 놓칠 수 있어 선취권의 증거가 되지 않는다.

## 8.2　검색과 재현 방법

2026년 12월 20일 기준 공개 웹과 arXiv 전문 검색에서 에이전트 공개, 조합적 추론, 지식 기반 정책, 충돌 하이퍼그래프, 단체 복합체 조인, 분할 운영, 가시적 선택과 스케줄링을 따라갔다. 검색 결과에서 원문 정의·명제·예제와 직접 비교하거나 초록 수준의 근거로 제한했다. 기본 출처에는 S, 이번에 추가한 비교 자료에는 R을 붙였다. 인용 번호는 우선순위나 동료 심사 여부를 뜻하지 않는다.

대상 원고는 비공개 Git 커밋 493dce3으로 고정했다. 내부 커밋 날짜는 공적인 발표일을 확정하지 못한다. 모든 언어와 학술 색인, 특허, 미공개 원고를 전수 조사하지 않았다. 이 검토는 공개 자료로 주장을 반박해 본 기술 검토이며 동료 심사 판정은 아니다.

## 8.3　반증 가능한 다음 단계

서로 다른 두 방에서 같은 수신자에게 전달되는 합성 업무를 사전에 고정하고, 발신자·본문을 따로 검사하는 방식과 결합 검사 방식을 대조한다. 두 정책에서 본문, 작업 목록, 관찰자, 전달 지연을 동일하게 유지한 뒤 위반 건수와 잘못 보류한 업무 가치를 함께 공개한다. 숨긴 발신자를 시각이나 방 이름으로 다시 식별할 수 있으면 관찰 모형을 수정한다.

[실험 저장소](https://github.com/Kairose-master/agent-message-lab) 안의 research 폴더에 검색식, 출처별 근거, 전수 검사 코드, 집계 결과를 함께 보관했다. 사용한 모델은 모두 결정적 합성 사례다.

<!-- page -->

# 비교 문헌　·　수학과 에이전트 시스템

**[R01]** Q. Dao et al.. [Extended Nestohedra and their Face Numbers](https://www-users.cse.umn.edu/~reiner/REU/DaoMengWellmanXuYostWolffYu2019.pdf#page=25). 2019 manuscript.

**[R02]** J. Xie & S. Li. [OCELOT: Inference-Leakage Budgets for Privacy-Preserving LLM Agents](https://arxiv.org/abs/2606.12341). arXiv:2606.12341.

**[R03]** J. Xu et al.. [MNC: Scope-Bound Semantic Declassification for Private LLM-Agent Communication](https://arxiv.org/pdf/2608.01719#page=4). arXiv:2608.01719.

**[R04]** Y. Ma & S. Schmid. [SecureClaw: Clawing Back Control of LLM Agents](https://schmiste.github.io/neurips26secureclaw.pdf). arXiv:2606.09549v3.

**[R05]** S. Asif & M. Mohammadi Amiri. [Information-Theoretic Privacy Control for Sequential Multi-Agent LLM Systems](https://arxiv.org/abs/2603.05520). arXiv:2603.05520.

**[R06]** S. N. Guria et al.. [ANOSY: Approximated Knowledge Synthesis with Refinement Types for Declassification](https://arxiv.org/abs/2203.12069). arXiv:2203.12069.

**[R07]** J. Biskup. [History-Dependent Inference Control of Queries by Dynamic Policy Adaption](https://dl.ifip.org/db/conf/dbsec/dbsec2011/Biskup11.pdf). DBSec 2011.

**[R08]** J. Chomicki & J. Marcinkowski. [Minimal-Change Integrity Maintenance Using Tuple Deletions](https://cse.buffalo.edu/~chomicki/papers-ic05.pdf#page=11). author PDF.

**[R09]** S. De Capitani di Vimercati et al.. [Fragments and Loose Associations: Respecting Privacy in Data Publishing](https://spdp.di.unimi.it/papers/pvldb2010.pdf). PVLDB 2010.

**[R10]** C. Lee et al.. [Implementing Linearizability at Large Scale and Low Latency](https://www.sigops.org/s/conferences/sosp/2015/current/2015-Monterey/126-lee-online.pdf). SOSP 2015.

**[R11]** Kobe University, JST CREST. [2 × 2 × 2 basic move](https://www.math.kobe-u.ac.jp/crest-c/2009-09/Lec/aoki-takemura-ohp.pdf#page=69). lecture slides.

**[R12]** M. S. Alvim et al.. [A Game-Theoretic Approach to Information-Flow Control via Protocol Composition](https://arxiv.org/abs/1803.10042). arXiv:1803.10042.

**[R13]** Y. Kawamoto & T. Given-Wilson. [Quantitative Information Flow for Scheduler-Dependent Systems](https://arxiv.org/abs/1509.08562). arXiv:1509.08562.

**[R14]** P. L. Williams & R. D. Beer. [Nonnegative Decomposition of Multivariate Information](https://arxiv.org/abs/1004.2515). arXiv:1004.2515.

**[R15]** F. Furini. [Circulations and their decomposition](https://fabiofurini.github.io/network-optimization/flows/min-cost-flow/circulations-and-their-decomposition/). Network Optimization.

<!-- page -->

# 기초 문헌　·　선행 원고에서 인용한 자료

**[S01]** A. Sabelfeld and D. Sands. [Declassification: Dimensions and Principles](https://cs-www.cs.yale.edu/homes/dsc5/papers/sabelfeld-sands-jcs07.pdf). J. Computer Security 17(5), 517-548 (2009).

**[S02]** A. C. Myers and B. Liskov. [A Decentralized Model for Information Flow Control](https://www.cs.cornell.edu/andru/papers/iflow-sosp97/). SOSP 1997.

**[S08]** OWASP. [Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html). Cheat Sheet Series.

**[S19]** E. Debenedetti et al.. [Defeating Prompt Injections by Design](https://arxiv.org/pdf/2503.18813). arXiv 2503.18813 (2025).

**[S20]** M. Costa et al.. [Securing AI Agents with Information-Flow Control](https://arxiv.org/pdf/2505.23643). arXiv 2505.23643 (2025).

**[S25]** T. Pasquier et al.. [Practical Whole-System Provenance Capture](https://camflow.org/publications/socc-2017.pdf). SoCC 2017.

**[S28]** B. Schneier and J. Kelsey. [Secure Audit Logs to Support Computer Forensics](https://www.schneier.com/academic/archives/1999/05/secure_audit_logs_to.html). ACM TISSEC 1999.

**[S32]** N. Hardy. [The Confused Deputy (or why capabilities might have been invented)](https://www.cs.utexas.edu/~witchel/380L/papers/hardy88confused.pdf). ACM SIGOPS Operating Systems Review 22(4), 36-38 (1988).

**[S34]** MCP. [Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). 2026-07-28.

**[S37]** A. Birgisson et al.. [Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud](https://research.google/pubs/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/). NDSS 2014.

**[S53]** Kairose-master. [Agent Messaging Architecture](https://github.com/Kairose-master/agent-messaging-architecture/blob/79b2b3f81967aafa9f26588460c1f07025df5e4e/content/en/chapters/ch08-case-study-peersync.md). Online monograph, snapshot 79b2b3f (2026).

**[S61]** V. Patil et al.. [The Sum Leaks More Than Its Parts: Compositional Privacy Risks and Mitigations in Multi-Agent Collaboration](https://arxiv.org/abs/2509.14284). arXiv:2509.14284 (2025).

**[S62]** J. Xu et al.. [Selection-Invariant Communication Compilers for Privacy-Aware Multi-Agent LLM Workflows](https://arxiv.org/abs/2609.26076). arXiv:2609.26076 (2026).

**[S63]** K. Kenthapadi, N. Mishra & K. Nissim. [Denials leak information: Simulatable auditing](https://theory.stanford.edu/~nmishra/Papers/denialsLeakInformation.pdf). J. Comput. Syst. Sci. 79, 1322–1340 (2013).

**[S64]** P. Mardziel et al.. [Dynamic Enforcement of Knowledge-based Security Policies](https://www.cs.umd.edu/~mwh/papers/beliefpol.pdf). CSF, 114–128 (2011).

**[S65]** S. Hunt and D. Sands. [A Quantale of Information](https://research.chalmers.se/publication/528939/file/528939_Fulltext.pdf). CSF, 94–108 (2021).

**[S66]** P. Bailis et al.. [Coordination Avoidance in Database Systems](https://www.vldb.org/pvldb/vol8/p185-bailis.pdf). PVLDB 8(3), 185–196 (2014).

**[S67]** V. Balegas et al.. [Extending Eventually Consistent Cloud Databases for Enforcing Numeric Invariants](https://arxiv.org/pdf/1503.09052). arXiv:1503.09052 (2015).
