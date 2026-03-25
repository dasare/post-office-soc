# Alert Tuning Log — Post Office SOC

**Purpose:** Document all SIEM alert threshold adjustments, false positive identifications, and detection rule modifications. Reviewed monthly by SOC lead.

---

## Tuning Entry Template

```
### TUNE-[NUMBER]
**Date:** [DATE]
**Analyst:** [NAME]
**Alert/Rule:** [Splunk saved search name or Suricata rule SID]
**Before:** [Previous threshold/configuration]
**After:** [New threshold/configuration]
**Rationale:** [Why the change was made — false positive description or operational need]
**Impact:** [Expected reduction in false positives or improvement in detection]
**Approved By:** [SOC Lead / self for minor threshold adjustments]
```

---

## Tuning Entries

### TUNE-001
**Date:** [DATE]
**Analyst:** Daniel Asare
**Alert/Rule:** `PO-Alert: SSH Brute Force`
**Before:** Trigger on >5 failed SSH attempts from single IP
**After:** Trigger on >10 failed SSH attempts in 5-minute window from single IP
**Rationale:** The original threshold of 5 generated false positives from legitimate users mistyping passwords 2-3 times then succeeding. Adding a time window (5 minutes) and raising the count to 10 eliminates routine mistyped password alerts while still catching actual brute force patterns (which typically involve 50+ attempts in rapid succession).
**Impact:** Estimated 60% reduction in false positive SSH alerts. No impact on true positive detection — real brute force attacks exceed 10 attempts within seconds.
**Approved By:** Self (minor threshold adjustment)

### TUNE-002
**Date:** [DATE]
**Analyst:** Daniel Asare
**Alert/Rule:** Nginx 404 monitoring
**Before:** No specific alert — manual review of 404s
**After:** Created saved search: `PO-Alert: Web Scanning` — triggers on >20 404s from single IP in 10-minute window
**Rationale:** During Saturday attack simulation, identified that individual 404s are noise (broken links, typos, bots). Scanning patterns generate 20+ 404s rapidly. Threshold set at 20/10min based on observed scanning behavior.
**Impact:** New detection capability — previously had no automated web scanning detection.
**Approved By:** Self (new detection rule)

### TUNE-003
**Date:** [DATE]
**Analyst:** Daniel Asare
**Alert/Rule:** [PLACEHOLDER — document during weekend sprint]
**Before:** [Original state]
**After:** [Adjusted state]
**Rationale:** [Observed false positive or gap during lab operations]
**Impact:** [Expected improvement]
**Approved By:** [Self]

---

## Monthly Review Notes

*[DATE]: Initial tuning entries created during SOC lab build. Will continue to refine thresholds as more operational data is collected.*

---

*Post Office SOC — Tuning is the difference between a noisy SIEM and an effective one.*
