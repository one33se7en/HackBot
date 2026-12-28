# State repair report — 2026-12-19

Repaired by recomputing the new host-local completion gate for every persisted target state.
All changed state files were backed up beside the original as `state.json.bak-repair-20261219`.

## Summary

- target state files inspected: 23
- previously `completion_review: PASSED`: 22
- changed to `INCOMPLETE` because they fail the new gate: 22
- already non-PASSED and left untouched: 1

## Repaired hosts

| host | reasons |
|---|---|
| ads.mtn.com | phases not PASSED: recon, recon_overseer |
| alt.mtn.com | 73 unresolved coverage cells (15/87) |
| analytics-civ-sit-mmn.mtn.com | phases not PASSED: recon, assessment_overseer; 1 unresolved coverage cells (29/29) |
| analytics-swz-sit-mmn.mtn.com | 27 unresolved coverage cells (2/29) |
| ans-lab.uc.mtn.com | no host-local coverage cells |
| ans.lab.uc.mtn.com | no host-local coverage cells |
| ans.uc.mtn.com | no host-local coverage cells |
| anvil.mtn.com | phases not PASSED: recon_creative, recon_overseer, security_assessment, assessment_creative, assessment_overseer, validator, impact_review, reporter; no host-local coverage cells |
| api.studio.kente.mtn.com | phases not PASSED: recon_creative, recon_overseer, security_assessment, assessment_creative, assessment_overseer, validator, impact_review, reporter; no host-local coverage cells |
| apiconnect.mtn.com | no host-local coverage cells |
| apiocore-lab.uc.mtn.com | no host-local coverage cells |
| apiocore.uc.mtn.com | no host-local coverage cells |
| appx.developers.mtn.com | no host-local coverage cells |
| asap.mtn.com | phases not PASSED: recon_creative, recon_overseer, security_assessment, assessment_creative, assessment_overseer, validator, impact_review, reporter; no host-local coverage cells |
| atlas-dev.mtn.com | no host-local coverage cells |
| bj.onetv3.mtn.com | no host-local coverage cells |
| cg.onetv3.mtn.com | no host-local coverage cells |
| dev-appx.developers.mtn.com | no host-local coverage cells |
| dev.developers.mtn.com | no host-local coverage cells |
| developers.mtn.com | phases not PASSED: recon_overseer; no host-local coverage cells |
| preprod-appx.developers.mtn.com | no host-local coverage cells |
| studio.kente.mtn.com | phases not PASSED: assessment_overseer; no host-local coverage cells |

## Notes

- A completion PASSED state was invalid when any required phase was not PASSED/NOT_APPLICABLE,
  when no host-qualified coverage cells exist, when any coverage status is unresolved
  (PENDING/IN_PROGRESS/POTENTIAL_FINDING/HUMAN_REVIEW_REQUIRED), or when a human review is pending.
- Existing phase statuses and all evidence/artifacts were left unchanged; only completion_review was
  downgraded so resume will assess the host again under the fixed gate.
- No scan process was running during this repair.
