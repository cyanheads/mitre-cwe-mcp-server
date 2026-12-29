---
name: mitre-cwe-guide
description: Use cwe_* tools to classify vulnerability root causes, investigate CWE-to-CAPEC attack mechanics, and navigate MITRE views. Use when mapping a finding to CWE, checking taxonomy or observed-CVE evidence, or following recorded CAPEC and ATT&CK relationships.
license: Apache-2.0
metadata:
  author: "cyanheads"
  version: "1.3"
---

## Scope

Use MITRE CWE and CAPEC catalog evidence to explain weakness mechanisms, compare candidate root causes, and research attack prerequisites and mitigations. No key is required. These tools do not scan an application, establish that a finding is exploitable, supply authoritative CVE assignments, or validate current ATT&CK coverage.

## Identifiers

Discover candidate CWE IDs through `cwe_search_weaknesses`; discover CWE view IDs through `cwe_list_reference`. A CWE view and a weakness share the CWE namespace but serve different purposes. CAPEC IDs come from weakness relations, `cwe_search_attack_patterns`, or CAPEC category/view members. Keep the prefix when carrying an ID between tools: a bare number takes the receiving tool's catalog family.

## Gates

- Before assigning a CWE to a vulnerability, retrieve the candidate's summary and inspect its description, ordinalities, and mapping notes. Compare the mechanism with the finding; search order alone does not establish the root cause. Respect the source's mapping usage and rationale, and inspect any suggested alternatives before choosing one. CWE groupings (categories in older catalogs), CAPEC categories, and views organize records and cannot stand in for a vulnerability root cause.
- Before treating an observed CVE or taxonomy match as a classification, read the matched evidence and candidate definition. MITRE's observed examples are not NVD's CVE-to-CWE assignments. Resolve the taxonomy name as well as its entry ID when the intended taxonomy or edition matters: an entry such as A1 can occur in more than one taxonomy.
- Before concluding that no weakness or attack pattern applies, distinguish an absent recorded mapping from an unsuccessful text search, restrictive filters, excluded inactive CAPEC patterns, or unevaluated view membership. Follow the returned guidance; absence of a crosswalk is not evidence of no relationship.
- Before claiming complete coverage, retrieve the sections and continuations needed for that claim. Default detail selections cover only their named sections, a view's direct members need not include its descendants, and a search page need not contain every match.
- Before making a freshness-sensitive claim, inspect `cwe_list_reference` versions and refresh health. Preserve the catalog dates and source status in the conclusion; a live hierarchy and loaded record details can disagree. Verify a recorded ATT&CK mapping against current ATT&CK material before presenting it as current coverage.

## Core chain

For a reported vulnerability, search from the described failure mechanism, then retrieve promising CWE definitions. When descending from a discouraged CWE, use hierarchy nodes’ `mappingUsage` to shortlist candidates. Compare their mapping notes and ordinalities with the finding before selecting a root cause. Retrieve applicable mitigation, platform, detection, or example sections to support the explanation. Keep the narrative beside each example's code: the source can present vulnerable, corrected, and attack code in the same example.

When a weakness relation carries `chainId`, look up that CWE separately. The relation’s `id` names the other weakness, while `chainId` identifies the compound weakness that links the steps.

From the selected CWE, follow its recorded CAPEC relations or use `cwe_search_attack_patterns`, then retrieve candidate prerequisites and execution flow with `cwe_get_attack_pattern`. Check that the described preconditions and method fit the scenario before carrying the mapping into the assessment.

## Workflows

**Finding candidates when the first search misses.** Text filters require every token. Start with the mechanism. Try a scanner label such as `sql-injection` for adjacent words. For a broader search, separate the words with spaces. Pasted quotes and typographic dashes work in ordinary text. The closed spelling `hardcoded` also finds `hard-coded`. Try the catalog's recorded alternate terminology. A preview may omit the matching passage. Read `summary` for extended descriptions, CWE background details and technical nuance. CAPEC hits that require extended text rank last. For `unknown_filter`, choose an exact label from the suggestions or discover it with `cwe_list_reference`. When a platform notice suggests an independent-class repeat, change only the named field, start without the old cursor, and deduplicate the combined results by CWE ID. The class describes recorded metadata. Assess applicability from each weakness's mechanism. If recorded CVE or taxonomy evidence is absent, search from the vulnerability description and report the distinction between a candidate classification and a recorded mapping.

**Exploring related attacks.** CWE-to-CAPEC search matches the exact recorded CWE ID, without expanding its hierarchy. If the task covers a weakness family, discover the relevant CWE descendants in the intended view and examine their mappings separately. Keep each pattern's recorded CWE relationship attached to it. For ATT&CK-led research, a parent technique search includes recorded subtechniques; retain the specific technique IDs returned rather than attributing every result directly to the parent.

**Reading lists and navigating classifications.** Discover a CWE view, then read its objective, audience, and source status with `cwe_get_view` before using it as the requested list. Preserve direct-member order. For annual CWE Top 25 metrics, cite `rankingSourceUrl` and use the reported rank. A catalog reference can point to another year. Distinguish a published zero from `N/A` or an absent measure. Use `cwe_search_weaknesses` for the view's weakness membership closure and `cwe_get_hierarchy` for paths or relatives. An empty member array on a filter-defined view requires inspecting its filter and guidance; it does not establish an empty classification. Keep view identity attached to hierarchy edges, including multiple parents. If a traversal is empty, check `guidance` for another view. Report recorded links separately when the live API omits them.

**Browsing CAPEC by mechanism or domain.** Retrieve CAPEC-1000 or CAPEC-3000 with `cwe_get_attack_pattern`, follow its member categories, then retrieve their pattern members. Select a pattern's `relations` and follow `childAttackPatterns` for more specific patterns; inspect each child's status because these rows include inactive entries. CWE view discovery does not list CAPEC views. Read a CAPEC record's type before treating it as attack mechanics; categories and views provide navigation.

**Choosing detail and continuing results.** Default and explicitly selected detail sections return complete. Use `sections: []` to inspect available sections and sizes before a large read, then select the evidence needed. Follow deferred IDs and example continuations. Pass `pagination.nextCursor` as `cursor` on the same tool with the original inputs and effective limit. Restore those inputs first if the cursor mismatches. If live hierarchy fails, retrieve source-recorded weakness relations and catalog health, label the evidence as recorded relations, and leave the live traversal unresolved. Recorded relations do not replace live children or descendants. If the catalog or topology changed, restart without `cursor` to keep snapshots separate.
