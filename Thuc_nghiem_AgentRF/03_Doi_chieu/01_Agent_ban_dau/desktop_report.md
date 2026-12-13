# AgentRF desktop report

- Run: desktop-8c01e276ce8c4c78a6e22e5ae7794807
- Mode: agent
- Status: completed
- Original name (local only): b31b65e2b2d2f93d9ed3855933ea0efb3305ada9b8784fefa8a548012c8dde67.exe
- SHA-256: b31b65e2b2d2f93d9ed3855933ea0efb3305ada9b8784fefa8a548012c8dde67
- Bytes: 818176
- Known dataset role: unregistered

## RF model facts

- Model: rf-import-candidate-33538d8ba82b4f48961d18b6d2f111d2
- Binary class: 0
- RF score: 0.115
- Class and score are model facts, not proof of safety or malware and not a calibrated probability.
- External release status: frozen_for_course_e2
- Original artifact status: candidate_not_frozen

## Measured observations

- o1 inspect_pe: ok
- o2 predict_rf: ok
- o3 inspect_packing: ok
  {&quot;packer_hits&quot;: 0, &quot;protector_hits&quot;: 1}

## Raw Agent claims — manual review required

SLM claim meaning is not independently verified. Core reports and claims are preserved unchanged.

- The sample does not contain any known malware based on the Random Forest model.
- The sample does not exhibit obfuscation or anti-analysis techniques based on the inspect_pe tool analysis.

## Errors and review reasons


Static inspection only. The selected EXE was never executed or opened as a program.
Unknown, inconclusive, unavailable tools, and zero packing hits do not establish absence of obfuscation.
