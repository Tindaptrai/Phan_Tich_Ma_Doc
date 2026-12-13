# AgentRF desktop report

- Run: desktop-4885bea5ecef41d6a536a50fe2cd5587
- Mode: agent
- Status: completed
- Original name (local only): mau_bai1b.exe
- SHA-256: edd71c4ea7b15ecf02ad1259cb3ade59407931a7366ae6557a4704e6826c4eda
- Bytes: 22016
- Known dataset role: unregistered

## RF model facts

- Model: rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2
- Binary class: 1
- RF score: 0.86
- Class and score are model facts, not proof of safety or malware and not a calibrated probability.
- External release status: frozen_for_course_e2
- Original artifact status: candidate_not_frozen

## Measured observations

- o1 inspect_pe: ok
- o2 predict_rf: ok
- o3 inspect_packing: ok
  {&quot;packer_hits&quot;: 0, &quot;protector_hits&quot;: 0, &quot;unknown_hits&quot;: 1, &quot;scan_inconclusive&quot;: true}

## Raw Agent claims — manual review required

SLM claim meaning is not independently verified. Core reports and claims are preserved unchanged.

- The sample has a high Random Forest score of 0.86, suggesting it is likely malicious.
- The sample is predicted to be malicious by the Random Forest model.

## Errors and review reasons


Static inspection only. The selected EXE was never executed or opened as a program.
Unknown, inconclusive, unavailable tools, and zero packing hits do not establish absence of obfuscation.
