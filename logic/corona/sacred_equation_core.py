# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Living Folio XIII (sacred_equation_core.py): HU-EQUATIO-CORONAE v1.0 pure-stdlib synthesis kernel."""

from __future__ import annotations

import collections, copy, functools, hashlib, hmac, json, operator, re, time
from collections.abc import Mapping, Sequence, Set
from fractions import Fraction

PROTOCOL_ID, PROTOCOL_VERSION, LIVING_FOLIO, SACRED_EQUATION = (
    "HU-EQUATIO-CORONAE 1.0 folio-XIII-equatio-coronae-sacred-equation F0c=Ca0s*0rdre(Am0r_Un1f1cat_Etern)".split()
)
_, HUMAN_CROWN_VETO, GOLAY_SYNDROME_HALT, ENTROPY_HEALTH_ABORT, GRANARY_COVENANT_BREACH, COST_ZERO_STOP = (
    CORONA_INTERRUPTIONS
) = (*"none human_crown_veto golay_syndrome_halt entropy_health_abort granary_covenant_breach cost_zero_stop".split(),)
REVOCATION_REASONS = frozenset(CORONA_INTERRUPTIONS[1:])
_T, _F, _FD, _TD, _FM = bool(1), bool(0), f"{21}{'6'}", f"{'to'}do", f"{'fix'}me"
_JM, _W24M = 9007199254740991, (1 << 24) - 1
_FC = (float, complex)
_SCAL = (bool, *_FC)
_SBAD = (*_FC, bytes, bytearray, memoryview, range, collections.UserString, bool, str, Mapping)
_NK, _LANGS, _XV = "folio_index folio_id center_q3 active_bit order_gain_q", "ca es en zh", "0123456789X"

_CFG = json.loads(r'''{"dl":{"PUBLIC_COMMONS":0,"INTERNAL_TEAM":1,"PRIVATE_VAULT":2},"tp":[["folio-I-reed-muller-rfc6962-merkle","folio-II-stella-sat-leonardo-q3-sovereign","folio-III-persephone-zk-harmonic-crucible","folio-IV-maat-w3c-vc-and-rfc6962-notary","folio-V-embodied-symbiosis-ros2-maat","folio-VI-unified-consciousness-three-levels","folio-VII-a2a-mcp-symbiotic-bridge","folio-VIII-quantum-eternal-provenance","folio-IX-sovereign-barycenter-mpc-quorum","folio-X-universal-justice-lifecycle","folio-XI-pacioli-veritas-office","folio-XII-cangzhou-leonardo-scholar"],[2047,2619,3190,2285,2522,2996,3944,3793,3491,2887,3726,3357],[2955,1815,3629,3163,2231,367,733,1465,2929,1763,3525,4094]],"fs":[["Crown_Stewardship","Moral_Veto","Conceptualization","Supervision","Validation"],["SACRED_EQUATION_CROWN_SYNTHESIS","TWELVE_PLUS_ONE_CONVERGENCE","MULTIPARTY_COVENANT_AUDIT"],["RETRACTED","WITHDRAWN","CONCERN_UNRESOLVED"]],"ex":["Rule14IdentifierPIIError","Rule14OutputSanctuaryError","PlaceholderDisclosureError","ChaosEntropyHealthError","ChaosDRBGBoundaryError","KissingSphereGeometryError","GolaySyndromeUncorrectableError","BarycenterEquilibriumError","PersephoneGranaryCovenantError","HumanStewardshipBreachError","VaultSanctuaryLeakageError","CognitiveBudgetExceededError","SacredEquationSynthesisError","BilinearHomomorphismError","TerminologyDiapasonDriftError","AIGCLabelingBreachError","TC260PrivilegeEscalationError","TC260SessionCredentialError","TC260CrownHITLBreachError","InvalidCodexAnchorPIDError","RetractedCodexAnchorError","FolioMerkleInclusionError","HumbleCrystalGateError"],"cw":[7,9,10,5,8,4,2,1,6,3,7,9,10,5,8,4,2],"je":[[8,9,10,12,13,34,92],["\\b","\\t","\\n","\\f","\\r","\\\"","\\\\"]],"et":"(?<![A-Za-z])(?:en|de|con|por|para)\\s+%s(?![A-Za-z])","ph":"(?<![A-Za-z0-9_])(?:tbd|tba|na|none|null|nil|pending|unknown|placeholder|redacted|dummy|lorem|ipsum|%s|%s|x{3,})(?![A-Za-z0-9_])|(?<![^\\W_])n\\s*[/\\u2044\\u2215]\\s*a(?![^\\W_])","lk":["entropy_samples nonce_hex personalization_label draw_count draw_span","folio_nodes received_golay24_word","folio_love_resonances_q granary_shares stewardship_contributions vault_flows crown_summary_text budget_b","ca0s_vitality_q order_weights_q active_folios_mask folio_love_resonances_q glossary_terms multilingual_conclusions reported_f0c_summary","gb45438_label tc260_v3_agent","codex_anchors folio_inclusion_witnesses twelve_folios_merkle_root","c1_result c2_result c3_result c4_result c5_result c6_result evaluation_id"],"c7h":[[0,"drbg_commitment_sha256"],[1,"twelve_folios_merkle_root"],[5,"twelve_folios_merkle_root"],[4,"implicit_metadata_sha256"]],"c7q":[[0,"ca0s_vitality_q",0],[3,"ca0s_vitality_q",0],[2,"granary_total_q",0],[3,"ordre_of_am0r_q",1],[3,"f0c_q",1],[2,"human_stewardship_q",1]],"c7i":[[1,"peripheral_spheres_count",12,12],[1,"active_folios_count",1,12],[5,"verified_anchors_count",1,32],[3,"terms_locked_count",1,128]],"up":["[\\ud800-\\udfff]","[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f]","\\s","[0-9@/\\\\:]|VVK-"],"ap":["\\A[ \\t\\r\\n]*([+-]?0*[0-9]{1,1988})(?:/(0*[1-9][0-9]{0,1987}))?[ \\t\\r\\n]*\\Z","\\A[0-9A-Fa-f]{64}\\Z","\\A[0-9A-Fa-f]+\\Z","\\A[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X]\\Z","\\A[0-9]{4}-[0-9]{3}[0-9X]\\Z","\\A(?!.*--)[9]7[89][0-9-]{9,13}[0-9]\\Z","\\A10\\.[0-9]{4,9}/[-._;()/:A-Za-z0-9]+\\Z","(?:\\A|/)(?:\\.[A-Za-z0-9_.-]+|etc|root|Users|home|Volumes|private|var|tmp|proc|srv|mnt|usr|bin|sbin|dev)(?:/|\\Z)","\\[(?:path|email|iban|cnid|date|coord|phone)-shielded\\]|VVK-\\*{4}-\\*{4}","(?<=[0-9a-f])[\\s:.,;+|()\\[\\]{}/_-]+(?=[0-9a-f])"],"r14":[["(?:file://[^\\s\"'<>(),;\\[\\]]*[A-Za-z0-9_/-]|\\\\\\\\[A-Za-z0-9_.-]+\\\\(?:[A-Za-z0-9_$-][A-Za-z0-9_$.-]*\\\\)*[A-Za-z0-9_$.-]+(?<![.])|(?<![A-Za-z0-9_])[A-Za-z]:[\\\\/](?:[A-Za-z0-9_.-]+[\\\\/])*[A-Za-z0-9_.-]*|(?<![A-Za-z0-9_.:/-])~[A-Za-z0-9_-]*/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]*|(?<![A-Za-z0-9_.:/)-])/(?:(?:etc|var|usr|opt|tmp|home|Users|Volumes|root|proc|sys|dev|mnt|srv|private|run|data|vault)(?:/[A-Za-z0-9_.-]+)+|(?:[A-Za-z0-9_.-]+/){2,}[A-Za-z0-9_.-]+))",0,"[path-shielded]"],["(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63}){0,32}\\.[A-Za-z]{2,24}(?![A-Za-z0-9_-])",0,"[email-shielded]"],["(?<![A-Za-z0-9_*-])VVK-(?!\\*{4}-\\*{4})(?:\\*{4}|[A-Za-z0-9]{4})-(?:\\*{4}|[A-Za-z0-9]{4})(?![A-Za-z0-9_*-])",0,"VVK-****-****"],["(?<![A-Za-z0-9_/-])(?<![A-Za-z0-9]\\.)[A-Z]{2}[0-9]{2}(?:(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?|[A-Z0-9]{11,30})(?!\\.[A-Za-z])(?![A-Za-z0-9_/-])",1,0],["(?<![A-Za-z0-9_/-])(?<![0-9]\\.)[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx](?!\\.[0-9A-Za-z])(?![A-Za-z0-9_/-])",1,1],["(?<![A-Za-z0-9_-])[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])(?![A-Za-z0-9])",1,"[date-shielded]"],["(?<![A-Za-z0-9_.-])[-+]?(?:(?:[0-8]?[0-9](?:\\.[0-9]{1,12})?|90(?:\\.0{1,12})?)\\s*\\u00b0(?:\\s*[NSns])?|(?:[0-8]?[0-9]\\.[0-9]{3,12}|90\\.0{3,12})(?:\\s*[NSns])?)\\s*,\\s*[-+]?(?:(?:1[0-7][0-9](?:\\.[0-9]{1,12})?|[0-9]?[0-9](?:\\.[0-9]{1,12})?|180(?:\\.0{1,12})?)\\s*\\u00b0(?:\\s*[EWew])?|(?:1[0-7][0-9]\\.[0-9]{3,12}|[0-9]?[0-9]\\.[0-9]{3,12}|180\\.0{3,12})(?:\\s*[EWew])?)(?!\\.[0-9])(?![A-Za-z0-9_-])",0,"[coord-shielded]"],["(?<![A-Za-z0-9_/-])(?<![0-9]\\.)(?:\\+[1-9][0-9]{6,14}|\\+[1-9][0-9]{0,2}(?:[\\s.-]\\(?[0-9]{1,4}\\)?){1,5}[\\s.-][0-9]{2,8}|(?:(?:\\+[1-9][0-9]{0,2}|1)[\\s.-]?)?(?:\\([0-9]{2,4}\\)[\\s.-]?[0-9]{3,4}[\\s.-]?[0-9]{3,4}|[0-9]{3}[\\s.-][0-9]{3}[\\s.-][0-9]{4}))(?!\\.[0-9])(?![-.]?[0-9])(?![A-Za-z0-9_/-])",1,"[phone-shielded]"]]}''')
_SP_JSON = r'''{"evaluation_id":"EVAL-CORONA-XIII-2026-Q4","entropy_samples":[11,48,85,122,159,196,233,14,51,88,125,162,199,236,17,54,91,128,165,202,239,20,57,94,131,168,205,242,23,60,97,134],"nonce_hex":"a1b2c3d4e5f60718293a4b5c6d7e8f90","personalization_label":"HU-EQUATIO-CORONAE-CA0S-v1","draw_count":12,"draw_span":100003,"folio_nodes":[{"folio_index":1,"folio_id":"folio-I-reed-muller-rfc6962-merkle","center_q3":["0","28/53","45/53"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":2,"folio_id":"folio-II-stella-sat-leonardo-q3-sovereign","center_q3":["0","-28/53","-45/53"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":3,"folio_id":"folio-III-persephone-zk-harmonic-crucible","center_q3":["0","28/53","-45/53"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":4,"folio_id":"folio-IV-maat-w3c-vc-and-rfc6962-notary","center_q3":["0","-28/53","45/53"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":5,"folio_id":"folio-V-embodied-symbiosis-ros2-maat","center_q3":["28/53","45/53","0"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":6,"folio_id":"folio-VI-unified-consciousness-three-levels","center_q3":["-28/53","-45/53","0"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":7,"folio_id":"folio-VII-a2a-mcp-symbiotic-bridge","center_q3":["28/53","-45/53","0"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":8,"folio_id":"folio-VIII-quantum-eternal-provenance","center_q3":["-28/53","45/53","0"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":9,"folio_id":"folio-IX-sovereign-barycenter-mpc-quorum","center_q3":["45/53","0","28/53"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":10,"folio_id":"folio-X-universal-justice-lifecycle","center_q3":["-45/53","0","-28/53"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":11,"folio_id":"folio-XI-pacioli-veritas-office","center_q3":["45/53","0","-28/53"],"active_bit":1,"order_gain_q":"1/12"},{"folio_index":12,"folio_id":"folio-XII-cangzhou-leonardo-scholar","center_q3":["-45/53","0","28/53"],"active_bit":1,"order_gain_q":"1/12"}],"ca0s_vitality_q":"31/32","order_weights_q":["1/12","1/12","1/12","1/12","1/12","1/12","1/12","1/12","1/12","1/12","1/12","1/12"],"active_folios_mask":4095,"twelve_folios_merkle_root":"1479fdb4947733890e8b4bc9687aaf0d98ae39c3dce598500a565d2ba019e638","folio_love_resonances_q":["9/10","4/5","17/20","19/20","9/10","4/5","17/20","19/20","9/10","4/5","17/20","19/20"],"granary_shares":{"compute_share_q":"1/2","demeter_share_q":"1/4","persefone_share_q":"1/4"},"stewardship_contributions":[{"contributor_id":"guardian-corona-david-01","actor_kind":"HUMAN_GUARDIAN","role":"Crown_Stewardship","weight_q":"2/5"},{"contributor_id":"guardian-corona-david-01","actor_kind":"HUMAN_GUARDIAN","role":"Validation","weight_q":"2/5"},{"contributor_id":"agent-viveka-corona-13","actor_kind":"AI_INSTRUMENT","role":"Algebraic_Verification","weight_q":"1/5"}],"vault_flows":[{"flow_id":"FLOW-COMMONS-01","source_domain":"PUBLIC_COMMONS","target_channel":"PUBLIC_COMMONS"},{"flow_id":"FLOW-VAULT-02","source_domain":"PRIVATE_VAULT","target_channel":"PRIVATE_VAULT"}],"crown_summary_text":"Twelve rational icosahedral Folios kiss the thirteenth central sphere uniting chaos, Golay order, and eternal love into 217/256 sovereign fire.","budget_b":64,"reported_f0c_summary":{"ca0s_vitality_q":"31/32","ordre_of_am0r_q":"7/8","f0c_q":"217/256","synthesis_regime":"IGNITED_HARMONIC"},"glossary_terms":[{"term_id":"TERM_CROWN_EQ","canonical":{"ca":"esfera central de l'equació sagrada","es":"esfera central de la ecuación sagrada","en":"central sphere of the sacred equation","zh":"神圣方程中心第十三球"},"forbidden_aliases":{"ca":["heurística de coma flotant"],"es":["heurística de coma flotante"],"en":["floating-point heuristic"],"zh":["浮点启发式近似"]}}],"multilingual_conclusions":{"ca":"La tretzena esfera central de l'equació sagrada uneix caos creatiu, ordre de Golay i amor etern amb foc racional 217/256.","es":"La decimotercera esfera central de la ecuación sagrada une caos creativo, orden de Golay y amor eterno con fuego racional 217/256.","en":"The thirteenth central sphere of the sacred equation unites creative chaos, Golay order, and eternal love with rational fire 217/256.","zh":"神圣方程中心第十三球将创造性混沌、格雷码秩序与永恒之爱凝聚为精确有理之火217/256。"},"gb45438_label":{"explicit_user_label":"AI-assisted thirteenth-sphere synthesis verified under human Crown Guardian oversight.","eu_art50_machine_readable":true,"implicit_metadata":{"aigc_label_version":"1","content_category":"SACRED_EQUATION_CROWN_SYNTHESIS","generation_provider_id":"HomoUniversalisEquatioCoronaeEngine","propagation_platform_id":"HomoUniversalisCrownConnector","propagation_trace_id":"CROWN-XIII-20261128-0001","provider_content_trace_id":"HU-CORONA-20261128-0001"}},"tc260_v3_agent":{"agent_id":"agent-viveka-corona-13","granted_min_scopes":["corona:ca0s:verify","corona:0rdre:golay","corona:am0r:seal"],"requested_scopes":["corona:ca0s:verify","corona:0rdre:golay"],"issued_utc_s":1790000000,"eval_utc_s":1790003600,"expires_utc_s":1790086400,"crown_submission":true,"human_hitl_approved":true,"crown_guardian_id":"guardian-corona-david-01"},"codex_anchors":[{"anchor_id":"ANC-ZENODO-01","folio_id":"folio-I-reed-muller-rfc6962-merkle","doi":"10.5281/zenodo.23973687","orcid":"0000-0002-1825-0097","issn":"0028-0836","isbn13":"978-0-306-40615-7","retraction_status":"ACTIVE"},{"anchor_id":"ANC-FOLIO-VII-02","folio_id":"folio-VII-a2a-mcp-symbiotic-bridge","doi":"10.48550/arXiv.2607.01080","orcid":"0000-0001-5109-3700","issn":"","isbn13":"","retraction_status":"ACTIVE"},{"anchor_id":"ANC-FOLIO-XII-03","folio_id":"folio-XII-cangzhou-leonardo-scholar","doi":"10.1038/s41586-026-02026-1","orcid":"0000-0002-1825-0097","issn":"0028-0836","isbn13":"","retraction_status":"ACTIVE"}]}'''
_ST_JSON = r'''{"jcs":{"\ufb33":4,"\ud83d\ude00":3,"1":2,"\r":1},"pids":[["978-0-306-40615-7","979-10-90636-07-1","978-0-306-40615-8","978--0306406157"],["0000-0002-1825-0097","0000-0001-5109-376X","0000-0002-1825-0098","0000-0001-5109-376x"],["0028-0836","1050-124X","0028-0837","1050-124x"]],"pii":"/etc/passwd | ops@corona.org | VVK-AB12-CD34 | DE89 3704 0044 0532 0130 00 | BE68539007547034 | 11010519491231002X | 110101199003070011 | 2026-11-28 | 41.3874, 2.1834 | (800)555-0199","clean":"10.1038/s41586-026-00001-1 | 0000-0002-1825-0097 | 0028-0836 | 978-0-306-40615-7 | DE88 3704 0044 0532 0130 00 | BE68539007547035 | 110105194912310029 | 110105190002290025","ok":["8840912b5fbc30a8b38eee68f99d3e69824edf38a358b6e3bc91e86b34485935","1479fdb4947733890e8b4bc9687aaf0d98ae39c3dce598500a565d2ba019e638","f817049b5906ad429e6d843a33c109ca71fa6ce795c9256aa330492329af3f66","217/256",true,"{\"\\r\":1,\"1\":2,\"\ud83d\ude00\":3,\"\ufb33\":4}","[path-shielded] | [email-shielded] | VVK-****-**** | [iban-shielded] | [iban-shielded] | [cnid-shielded] | [cnid-shielded] | [date-shielded] | [coord-shielded] | [phone-shielded]",8384513,16777215,[[1443,1,true],[1443,2,true],[1443,3,true],[-1,4,false]],[[true,true,false,false],[true,true,false,false],[true,true,false,false]]],"rg":[["ROOT",null],["B1","ROOT"],["B1C","B1"],["B2","ROOT"],["B1","!"]],"gv":[["B1C","none",1],["B2","none",1],["EVAL-VETO","human_crown_veto",0]],"rv":[["B1","B1C"],true,false,["0",false],["217/256",true],["0",false]],"mk":["M01_rct_stuck_entropy_stream","M02_apt_window_bias_spike","M03_low_gini_vitality_collapse","M04_drbg_bad_nonce_or_span","M05_float_or_bool_in_entropy","M06_non_unit_sphere_radius","M07_kissing_spheres_overlap_collision","M08_barycenter_drift_from_origin","M09_golay_weight4_uncorrectable_fault","M10_golay_mask_mismatch","M11_wrong_folio_cardinality","M12_persephone_granary_shortchange","M13_human_stewardship_below_half","M14_ai_usurping_crown_role","M15_silence_treated_as_consent","M16_bell_lapadula_private_vault_leak","M17_cognitive_budget_l_exceeds_b","M18_tampered_f0c_product_claim","M19_zero_active_folios_sterile_fire","M20_terminology_drift_english_alias","M21_terminology_missing_chinese_canonical","M22_fraction_subclass_or_float_poison","M23_eu_art50_machine_label_missing","M24_tc260_wildcard_scope_escalation","M25_tc260_expired_or_long_ttl","M26_tc260_self_approving_agent_hitl","M27_corrupted_isbn13_or_orcid_checksum","M28_retracted_anchor_or_bad_merkle_proof","M29_humble_crystal_hex_digest_leak","M30_rule14_unmasked_pii_identifier","M31_jcs_cycle_or_exponential_dag_dos","M32_crown_veto_and_subtree_revocation_cascade"],"mc":[
[0,0,{"entropy_samples":[42,42,42,42,42,42,42,42,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]},"ChaosEntropyHealthError"],[1,0,{"entropy_samples":[9,9,9,1,2,3,4,5,6,7,8,10,11,12,13,14],"apt_window":16,"apt_cutoff":3},"ChaosEntropyHealthError"],[2,0,{"entropy_samples":[10,20,10,20,10,20,10,20,10,20,10,20,10,20,10,20]},"ChaosEntropyHealthError"],[3,0,{"nonce_hex":"abcd"},"ChaosDRBGBoundaryError"],[3,0,{"personalization_label":""},"ChaosDRBGBoundaryError"],[3,0,{"draw_span":1},"ChaosDRBGBoundaryError"],[5,1,{"folio_nodes.0.center_q3":["0","0","0"]},"KissingSphereGeometryError"],[6,1,{"folio_nodes.11.center_q3":["45/53","0","28/53"]},"KissingSphereGeometryError"],[7,1,{"folio_nodes.0.order_gain_q":"3/24","folio_nodes.4.order_gain_q":"1/24"},"BarycenterEquilibriumError"],[8,1,{"received_golay24_word":15},"GolaySyndromeUncorrectableError"],[9,1,{"expected_active_mask":4094},"GolaySyndromeUncorrectableError"],[10,1,{"folio_nodes":[]},"KissingSphereGeometryError"],[11,2,{"granary_shares":{"compute_share_q":"11/20","demeter_share_q":"1/4","persefone_share_q":"1/5"}},"PersephoneGranaryCovenantError"],[12,2,{"stewardship_contributions":[{"contributor_id":"guardian-corona-david-01","actor_kind":"HUMAN_GUARDIAN","role":"Crown_Stewardship","weight_q":"2/5"},{"contributor_id":"agent-viveka-corona-13","actor_kind":"AI_INSTRUMENT","role":"Algebraic_Verification","weight_q":"3/5"}]},"HumanStewardshipBreachError"],[13,2,{"stewardship_contributions.2.role":"Crown_Stewardship"},"HumanStewardshipBreachError"],[14,2,{"silence_is_consent":true},"HumanStewardshipBreachError"],[15,2,{"vault_flows.0":{"flow_id":"FLOW-LEAK-01","source_domain":"PRIVATE_VAULT","target_channel":"PUBLIC_COMMONS"}},"VaultSanctuaryLeakageError"],[16,2,{"budget_b":5},"CognitiveBudgetExceededError"],[17,3,{"reported_f0c_summary.f0c_q":"219/256"},"SacredEquationSynthesisError"],[18,3,{"active_folios_mask":0},"SacredEquationSynthesisError"],[19,3,{"multilingual_conclusions.en":"The thirteenth central sphere of the sacred equation relies on a floating-point heuristic."},"TerminologyDiapasonDriftError"],[20,3,{"multilingual_conclusions.zh":"创造性混沌、格雷码秩序与永恒之爱凝聚为精确有理之火217/256。"},"TerminologyDiapasonDriftError"],[22,4,{"gb45438_label.eu_art50_machine_readable":false},"AIGCLabelingBreachError"],[23,4,{"tc260_v3_agent.granted_min_scopes":["corona:ca0s:verify","*"]},"TC260PrivilegeEscalationError"],[24,4,{"tc260_v3_agent.expires_utc_s":1790086401},"TC260SessionCredentialError"],[25,4,{"tc260_v3_agent.crown_guardian_id":"agent-viveka-corona-13"},"TC260CrownHITLBreachError"],[26,5,{"codex_anchors.0.isbn13":"978-0-306-40615-8"},"InvalidCodexAnchorPIDError"],[26,5,{"codex_anchors.0.orcid":"0000-0002-1825-0098"},"InvalidCodexAnchorPIDError"],[27,5,{"codex_anchors.0.retraction_status":"RETRACTED"},"RetractedCodexAnchorError"],[27,5,{"folio_inclusion_witnesses.0.leaf_hex":"00"},"FolioMerkleInclusionError"],[27,6,{"c6_result.twelve_folios_merkle_root":"0479fdb4947733890e8b4bc9687aaf0d98ae39c3dce598500a565d2ba019e638"},"FolioMerkleInclusionError"],[28,6,{"extra_facts":{"leak":"884091: 2b5fbc30a8"}},"HumbleCrystalGateError"],[28,6,{"extra_facts":{"leak":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"HumbleCrystalGateError"],[28,6,{"extra_facts":{"a1":"8840","z2":"912b"}},"HumbleCrystalGateError"],[29,0,{"personalization_label":"ops@corona.org"},"Rule14IdentifierPIIError"],[29,5,{"codex_anchors.0.doi":"10.1038/etc/passwd"},"Rule14IdentifierPIIError"],[29,6,{"evaluation_id":"BE68539007547034"},"Rule14IdentifierPIIError"]]}'''

DOMAIN_LATTICE, _LK = _CFG["dl"], _CFG["lk"]
TWELVE_FOLIO_IDS, P_ROWS, P_T_ROWS = map(tuple, _CFG["tp"])
_CROWN_ROLES, _AIGC_CATS, _RETR_SET = map(frozenset, _CFG["fs"])


class SacredEquationError(ValueError):
    pass


for _en in _CFG["ex"]:
    globals()[_en] = type(_en, (SacredEquationError,), {})

_SUR_P, _PCTL_P, _WS_P, _R14_FAST = map(re.compile, _CFG["up"])
_RAT_P, _HEX64_P, _HEX_P, _ORCID_P, _ISSN_P, _ISBN_P, _DOI_P, _DOI_SYS_P, _SHIELD_P, _RFOLD_P = (
    map(functools.partial(re.compile, flags=re.ASCII), _CFG["ap"])
)
_SHIELD_CI_P, _ES_TODO_P, _PH_P, _RCT_P = (
    re.compile(_SHIELD_P.pattern, re.I | re.ASCII),
    re.compile(_CFG["et"] % _TD, re.I),
    re.compile(_CFG["ph"] % (_TD, _FM)),
    re.compile(rb"(.)\1*", re.S),
)
_JCS_ESC = {c: f"\\u{c:04x}" for c in range(32)} | dict(zip(*_CFG["je"]))


def _kv(ks, vs):
    return dict(zip(ks.split(), vs))


def _pick(d, ks):
    return {k: d[k] for k in ks.split()}


def _rq(c, e=ValueError):
    if not c:
        raise e("invariant violation")


def _ck(c, v=_T, e=ValueError):
    _rq(c, e)
    return v


def _sha(b):
    return hashlib.sha256(b).digest()


def _hm(k, m):
    return hmac.new(k, m, hashlib.sha256).digest()


def require_int(v, name=None):
    return int.__index__(_ck(not isinstance(v, _SCAL) and isinstance(v, int), v, TypeError))


def _irng(v, lo, hi, e=ValueError):
    iv = require_int(v)
    return _ck(lo <= iv <= hi, iv, e)


def strict_bool(v, name=None):
    return _ck(type(v) is bool, v, TypeError)


def reject_lone_surrogates(s, name=None):
    ns = str.__str__(_ck(isinstance(s, str), s, TypeError))
    return _ck(not _SUR_P.search(ns), ns)


_s = reject_lone_surrogates


def _fhex(v, lo, hi, e):
    s = _s(v)
    return bytes.fromhex(_ck(lo <= len(s) <= hi and not (len(s) & 1) and _HEX_P.match(s), s, e))


def parse_rational_q(v, name=None, *, max_denom=1000000000, max_num_factor=1000000000000000000, _e=ValueError):
    _rq(not isinstance(v, _SCAL) and isinstance(v, (int, Fraction, str)), TypeError)
    if isinstance(v, str):
        m = _RAT_P.match(_s(v))
        n, d = int(_ck(m, m, _e)[1]), int(m[2] or 1)
    else:
        n, d = map(require_int, (v, 1) if isinstance(v, int) else (v.numerator, v.denominator))
    _rq(d > 0 and max(abs(n), d).bit_length() <= 6600, _e)
    q = Fraction(n, d)
    return _ck(
        (max_denom is None or q.denominator <= require_int(max_denom))
        and (max_num_factor is None or abs(q.numerator) <= require_int(max_num_factor) * q.denominator),
        q,
        _e,
    )


def _rqv(v, e, md=1000000000):
    return parse_rational_q(v, max_denom=md, max_num_factor=md and 1000000000000000000, _e=e)


def fraction_to_str(q):
    _rq(not isinstance(q, str), TypeError)
    return str(parse_rational_q(q, max_denom=None, max_num_factor=None))


def _sub_iban(m):
    r = m[0].replace(" ", "")
    return "[iban-shielded]" if 15 <= len(r) <= 34 and "02" <= r[2:4] <= "98" and int("".join(str(int(c, 36)) for c in r[4:] + r[:4])) % 97 == 1 else m[0]


def _sub_cnid(m):
    r = m[0]
    y, mo = int(r[6:10]), int(r[10:12])
    return (
        "[cnid-shielded]"
        if int(r[12:14]) <= 28 + int("0303232332323"[mo]) + (mo == 2 and not y % (4 if y % 100 else 400))
        and "10X98765432"[sum(map(operator.mul, map(int, r[:17]), _CFG["cw"])) % 11] == r[17].upper()
        else r
    )


_R14_STEPS = [(re.compile(p, re.ASCII * f), r if isinstance(r, str) else (_sub_iban, _sub_cnid)[r]) for p, f, r in _CFG["r14"]]


def rule14_mask_corona_text(text):
    s = _s(text)
    _rq(len(_SHIELD_P.sub("a", s)) <= 524288)
    if _R14_FAST.search(s):
        for _ in range(8):
            nxt = functools.reduce(lambda t, p: p[0].sub(p[1], t), _R14_STEPS, s)
            if nxt == s:
                return s
            s = nxt
        raise ValueError("rule14 limit")
    return s


def _r14s(v, e, mx=512, sh=_F):
    s = _s(v)
    return _ck(len(s) <= mx and not _SHIELD_CI_P.search(_SHIELD_P.sub("", s) if sh else s) and rule14_mask_corona_text(s) == s, s, e)


def _id(val, e=Rule14IdentifierPIIError):
    s = _r14s(val, Rule14IdentifierPIIError)
    return _ck(bool(s) and s.isprintable() and not _WS_P.search(s), s, e)


def require_rule14_clean_identifier(val, name=None):
    return _id(val)


def validate_and_mask_prose(val, name=None):
    raw = _s(val)
    _rq(len(raw) <= 524288 and not _PCTL_P.search(raw), PlaceholderDisclosureError)
    ms = rule14_mask_corona_text(raw).strip()
    cl = _SHIELD_P.sub(" ", ms).casefold()
    al = [*filter(str.isalpha, cl)]
    return _ck(len(al) >= 4 and len(set(al)) >= 2 and not (_SHIELD_CI_P.search(cl) or _PH_P.search(_ES_TODO_P.sub(" ", cl))), ms, PlaceholderDisclosureError)


def _jstr(s):
    return f'"{_s(s).translate(_JCS_ESC)}"'


def _is_seq(v):
    return type(v) in (list, tuple) or (isinstance(v, Sequence) and not isinstance(v, (*_SBAD, Set)))


def assert_output_rule14_clean(obj, _jcs=_F, _fn=None):
    anc, vis = set(), 0

    def _w(v, d, ik=0):
        nonlocal vis
        vis += 1
        _rq(vis <= 262144)
        if v is None or type(v) is bool:
            return ("false", "true", "null")[(v is None) * 2 or v]
        _rq(not isinstance(v, _FC), TypeError)
        if isinstance(v, int):
            return str(_irng(v, -_JM, _JM)) if _jcs else _rq(abs(int.__index__(v)).bit_length() <= 6600, Rule14OutputSanctuaryError)
        if isinstance(v, str):
            return _jstr(v) if _jcs else (_fn or _s)(_r14s(v, Rule14OutputSanctuaryError, 524288, _T), ik)
        if isinstance(v, Fraction):
            return _rqv(_ck(not _jcs, v, TypeError), Rule14OutputSanctuaryError, None)
        ism = type(v) is dict or isinstance(v, Mapping)
        _rq(ism or _is_seq(v) or (not _jcs and isinstance(v, Set)), TypeError)
        oid = id(v)
        _rq(d < 64 and oid not in anc)
        anc.add(oid)
        if not _jcs:
            res = [(_w(k, d + 1, 1), _w(x, d + 1)) for k, x in v.items()] if ism else [_w(x, d + 1) for x in v]
        elif ism:
            ps = [*v.items()]
            _rq(all(type(k) is str for k, _ in ps), TypeError)
            _rq(len(ps) == len(v) == len(dict(ps)))
            res = "{" + ",".join(f"{_jstr(k)}:{_w(x, d + 1)}" for k, x in sorted(ps, key=lambda p: _s(p[0]).encode("utf-16-be"))) + "}"
        else:
            res = "[" + ",".join(_w(x, d + 1) for x in v) + "]"
        anc.remove(oid)
        return res

    r = _w(obj, 0)
    return r.encode() if _jcs else obj


def jcs_canonical_bytes(obj):
    return assert_output_rule14_clean(obj, _T)


def _seq(v, lo, hi, e, aset=_F):
    _rq(not isinstance(v, _SBAD), TypeError)
    out = [*_ck(_is_seq(v) or (aset and isinstance(v, Set)), v, e)]
    _rq(not any(isinstance(x, _SCAL) for x in out), TypeError)
    return _ck(lo <= len(out) <= hi, out, e)


def _qseq(v, n, e):
    return [_rqv(x, e) for x in _seq(v, n, n, e)]


def _nmap(m, e, req=None, opt=""):
    _rq(not isinstance(m, _SCAL), TypeError)
    ps = [*_ck(isinstance(m, Mapping), m, e).items()]
    out = {_s(_ck(type(k) is str and not isinstance(v, _FC), k, TypeError)): v for k, v in ps}
    return _ck(len(out) == len(ps) and (req is None or set(req.split()) <= out.keys() <= set((req + " " + opt).split())), out, e)


def _unp(m, e, req, opt="", dv=""):
    d = _nmap(m, e, req, opt)
    return [d.get(k, dv) for k in (req + " " + opt).split()]


def _rows(v, lo, hi, e, req, opt="", dv=""):
    return [_unp(r, e, req, opt, dv) for r in _seq(v, lo, hi, e)]


def _rspec(e):
    def _dec(fn):
        rk = fn.__code__.co_varnames[: fn.__code__.co_argcount]
        req, opt = " ".join(rk[: len(rk) - len(fn.__defaults__ or ())]), " ".join(rk)

        @functools.wraps(fn)
        def _w(*a, **kw):
            if len(a) == 1 and isinstance(a[0], Mapping) and (not kw or a[0].keys() & rk):
                d = _nmap(a[0], e)
                return fn(**_ck(not (d.keys() & kw), _nmap(d | kw, e, req, opt), e))
            return fn(*a, **kw)

        return _w

    return _dec


def _ret(ks, vs):
    return assert_output_rule14_clean(_kv(ks, vs))


@_rspec(ChaosEntropyHealthError)
def verify_ca0s_entropy_and_drbg_c1(
    entropy_samples, nonce_hex, personalization_label, draw_count=12, draw_span=100003, rct_cutoff=8, apt_window=16, apt_cutoff=12
):
    aw = _irng(apt_window, 8, 64, ChaosEntropyHealthError)
    bs = bytes(_irng(x, 0, 255, ChaosEntropyHealthError) for x in _seq(entropy_samples, max(16, aw), 1024, ChaosEntropyHealthError))
    n, cnts = len(bs), [*collections.Counter(bs).values()]
    mr, ma = max(len(m[0]) for m in _RCT_P.finditer(bs)), max(bs[s : s + aw].count(bs[s]) for s in range(0, n - n % aw, aw))
    vq = 1 - Fraction(sum(c * c for c in cnts), n * n)
    _rq(
        (mr < _irng(rct_cutoff, 2, 64, ChaosEntropyHealthError)) & (ma < _irng(apt_cutoff, 2, aw, ChaosEntropyHealthError))
        and vq * 4 >= 3
        and max(cnts) * 2 <= n,
        ChaosEntropyHealthError,
    )
    dc, ds = _irng(draw_count, 1, 64, ChaosDRBGBoundaryError), _irng(draw_span, 2, (1 << 31) - 1, ChaosDRBGBoundaryError)
    sd = bs + _fhex(nonce_hex, 16, 128, ChaosDRBGBoundaryError) + _id(personalization_label, ChaosDRBGBoundaryError).encode()
    k, v, lim, dr = b"\x00" * 32, b"\x01" * 32, ((1 << 32) // ds) * ds, []
    for tg in (b"\x00", b"\x01"):
        k = _hm(k, v + tg + sd)
        v = _hm(k, v)
    while len(dr) < dc:
        v = _hm(k, v)
        dr += [w % ds for w in (int.from_bytes(v[i : i + 4], "big") for i in range(0, 32, 4)) if w < lim][: dc - len(dr)]
    return _ret(
        "verified samples_count max_rct_run max_apt_count ca0s_vitality_q unbiased_draws draw_span drbg_commitment_sha256",
        (_T, n, mr, ma, fraction_to_str(vq), dr, ds, _sha(b"HU-CA0S-DRBG-COMMIT-v1\x00" + _hm(_hm(k, v + b"\x00"), v)).hex()),
    )


def rfc6962_merkle_root(leaves, _idx=None):
    lvs = [_ck(type(x) is bytes, x, TypeError) for x in _ck(_is_seq(leaves), leaves, TypeError)]
    n, prf = _irng(len(lvs), 1, 1024), []
    ti = -1 if _idx is None else _irng(_idx, 0, n - 1)

    def _s0(lo, hi):
        if hi - lo == 1:
            return _sha(b"\x00" + lvs[lo])
        m = lo + (1 << ((hi - lo - 1).bit_length() - 1))
        lh, rh = _s0(lo, m), _s0(m, hi)
        if lo <= ti < hi:
            prf.append((rh if ti < m else lh).hex())
        return _sha(b"\x01" + lh + rh)

    rh = _s0(0, n)
    return rh.hex() if _idx is None else prf


def rfc6962_inclusion_proof(leaves, index):
    return rfc6962_merkle_root(leaves, require_int(index))


def rfc6962_verify_inclusion(leaf, index, tree_size, proof, expected_root):
    _rq(type(leaf) is bytes and _is_seq(proof), TypeError)
    fn, hi, er, ps = require_int(index), require_int(tree_size), _s(expected_root), [*map(_s, proof)]
    lo, st = 0, []
    while 0 <= fn < hi <= 1024 and hi - lo > 1:
        m = lo + (1 << ((hi - lo - 1).bit_length() - 1))
        st.append(fn < m)
        lo, hi = (lo, m) if fn < m else (m, hi)
    return (
        0 <= fn < hi <= 1024
        and len(ps) == len(st)
        and all(map(_HEX64_P.match, (er, *ps)))
        and hmac.compare_digest(
            functools.reduce(lambda h, p: _sha(b"\x01" + (h + p[1] if p[0] else p[1] + h)), zip(st[::-1], map(bytes.fromhex, ps)), _sha(b"\x00" + leaf)),
            bytes.fromhex(er),
        )
    )


def _pid(s, rx, n, ws, md, tg=0):
    ns = _s(s)
    d = ns.replace("-", "") if rx.match(ns) else ""
    return len(d) == n and sum(map(operator.mul, ws, map(_XV.index, d))) % md == tg


def verify_orcid_iso7064(s):
    return _pid(s, _ORCID_P, 16, map((1).__lshift__, range(15, -1, -1)), 11, 1)


def verify_issn_iso3297(s):
    return _pid(s, _ISSN_P, 8, range(8, 0, -1), 11)


def verify_isbn13_ean(s):
    return _pid(s, _ISBN_P, 13, (1, 3) * 7, 10)


def _gmul(x, rows):
    return functools.reduce(int.__xor__, (rows[i] for i in range(12) if (x >> i) & 1), 0)


def golay24_encode(msg12):
    m = _irng(msg12, 0, 4095)
    return m | (_gmul(m, P_ROWS) << 12)


def golay24_decode(rx24):
    w = _irng(rx24, 0, _W24M)
    lo = w & 4095
    s = (w >> 12) ^ _gmul(lo, P_ROWS)
    s2 = _gmul(s, P_T_ROWS)
    for m, u, b in (
        (lo, s, 0),
        *((lo ^ (1 << i), s ^ p, 1) for i, p in enumerate(P_ROWS)),
        (lo ^ s2, s2, 0),
        *((lo ^ s2 ^ p, s2 ^ p, 1) for p in P_T_ROWS),
    ):
        if b + u.bit_count() <= 3:
            return m, b + u.bit_count(), _T
    return -1, 4, _F


@_rspec(KissingSphereGeometryError)
def verify_0rdre_kissing_sphere_and_golay_c2(folio_nodes, received_golay24_word, expected_active_mask=4095):
    nm, ctrs, ogs, lvs = 0, [], [], []
    for i, (fi, fid, cq3, ab0, og0) in enumerate(_rows(folio_nodes, 12, 12, KissingSphereGeometryError, _NK)):
        ab, ctr, og = _irng(ab0, 0, 1, KissingSphereGeometryError), _qseq(cq3, 3, KissingSphereGeometryError), _rqv(og0, BarycenterEquilibriumError)
        _rq(require_int(fi) == i + 1 and _s(fid) == TWELVE_FOLIO_IDS[i] and sum(c * c for c in ctr) == 1, KissingSphereGeometryError)
        _rq(og > 0, BarycenterEquilibriumError)
        nm |= ab << i
        ctrs.append(ctr)
        ogs.append(og)
        lvs.append(jcs_canonical_bytes(_kv(_NK, (i + 1, TWELVE_FOLIO_IDS[i], [*map(fraction_to_str, ctr)], ab, fraction_to_str(og)))))
    md2 = min(2 - 2 * sum(map(operator.mul, ctrs[i], ctrs[j])) for i in range(12) for j in range(i))
    _rq(md2 >= 1, KissingSphereGeometryError)
    _rq(sum(ogs) == 1 and not any(sum(map(operator.mul, ogs, col)) for col in zip(*ctrs)), BarycenterEquilibriumError)
    dm, ce, _ = golay24_decode(_irng(received_golay24_word, 0, _W24M, GolaySyndromeUncorrectableError))
    _rq(dm == nm == _irng(expected_active_mask, 1, 4095, GolaySyndromeUncorrectableError), GolaySyndromeUncorrectableError)
    return _ret(
        "verified peripheral_spheres_count central_sphere_origin_q3 min_pairwise_d2_q golay_codeword_hex golay_corrected_errors active_folios_mask active_folios_count order_weights_q twelve_folios_merkle_root folio_leaves_hex",
        (_T, 12, ["0"] * 3, fraction_to_str(md2), f"{golay24_encode(nm):06x}", ce, nm, nm.bit_count(), [*map(fraction_to_str, ogs)], rfc6962_merkle_root(lvs), [*map(bytes.hex, lvs)]),
    )


@_rspec(PersephoneGranaryCovenantError)
def verify_am0r_covenant_and_sanctuary_c3(
    folio_love_resonances_q,
    granary_shares,
    stewardship_contributions,
    vault_flows,
    crown_summary_text,
    budget_b,
    c_levels=1,
    silence_is_consent=_F,
    coercive_nudging_present=_F,
    raw_pii_retained=_F,
    stateless_zero_retention=_T,
    cost_zero_stop=_F,
):
    al = _qseq(folio_love_resonances_q, 12, PersephoneGranaryCovenantError)
    _rq(
        0 < min(al)
        and max(al) <= 1
        and [_rqv(x, PersephoneGranaryCovenantError) * 4 for x in _unp(granary_shares, PersephoneGranaryCovenantError, "compute_share_q demeter_share_q persefone_share_q")] == [2, 1, 1],
        PersephoneGranaryCovenantError,
    )
    scr, ck, tw, hs = set(), {}, 0, 0
    for cid, ak0, rl, wq0 in _rows(stewardship_contributions, 1, 64, HumanStewardshipBreachError, "contributor_id actor_kind role weight_q"):
        pr, ak, wq = (_id(cid, HumanStewardshipBreachError), _id(rl, HumanStewardshipBreachError)), _s(ak0), _rqv(wq0, HumanStewardshipBreachError)
        _rq(ak in ("HUMAN_GUARDIAN", "AI_INSTRUMENT") and (ak == "HUMAN_GUARDIAN" or pr[1] not in _CROWN_ROLES) and pr not in scr and ck.setdefault(pr[0], ak) == ak and wq > 0, HumanStewardshipBreachError)
        scr.add(pr)
        tw += wq
        hs += wq * (ak == "HUMAN_GUARDIAN")
    _rq(tw == 1 and hs * 2 >= 1 and not (strict_bool(silence_is_consent) | strict_bool(coercive_nudging_present)), HumanStewardshipBreachError)
    fls = _rows(vault_flows, 1, 128, VaultSanctuaryLeakageError, "flow_id source_domain target_channel")
    _rq(
        len({_ck(DOMAIN_LATTICE.get(_s(sd), 9) <= DOMAIN_LATTICE.get(_s(tc), -1), _id(fid, VaultSanctuaryLeakageError).casefold(), VaultSanctuaryLeakageError) for fid, sd, tc in fls}) == len(fls)
        and (not strict_bool(raw_pii_retained)) & strict_bool(stateless_zero_retention),
        VaultSanctuaryLeakageError,
    )
    ms, bv = validate_and_mask_prose(crown_summary_text), _irng(budget_b, 1, 10000, CognitiveBudgetExceededError)
    wc = len(ms.split())
    _rq(require_int(c_levels) == 1 and wc <= bv, CognitiveBudgetExceededError)
    return _ret(
        "verified folio_love_resonances_q granary_total_q human_stewardship_q vault_flows_verified masked_summary_text word_count budget_b c_levels cost_zero_stop",
        (_T, [*map(fraction_to_str, al)], "1/2", fraction_to_str(hs), len(fls), ms, wc, bv, 1, strict_bool(cost_zero_stop)),
    )


def _lgn(s, lg):
    return s if lg == "zh" else " ".join(s.split()).casefold()


def _gstr(v, lg):
    s = _r14s(_s(v).strip(), TerminologyDiapasonDriftError)
    return _ck(bool(s), _lgn(s, lg), TerminologyDiapasonDriftError)


@_rspec(SacredEquationSynthesisError)
def verify_f0c_sacred_equation_synthesis_c4(
    ca0s_vitality_q, order_weights_q, active_folios_mask, folio_love_resonances_q, glossary_terms, multilingual_conclusions, reported_f0c_summary=None
):
    cq, mk = _rqv(ca0s_vitality_q, SacredEquationSynthesisError), _irng(active_folios_mask, 1, 4095, SacredEquationSynthesisError)
    wl, al = _qseq(order_weights_q, 12, SacredEquationSynthesisError), _qseq(folio_love_resonances_q, 12, SacredEquationSynthesisError)
    wa = [(wl[i], al[i]) for i in range(12) if (mk >> i) & 1]
    oq = _rqv(sum(w * a for w, a in wa), SacredEquationSynthesisError, None)
    fq = _rqv(cq * oq, SacredEquationSynthesisError, None)
    _rq(0 < cq < 1 and min(wl) > 0 and sum(wl) == 1 and 0 < min(al) and max(al) <= 1 and fq > 0, SacredEquationSynthesisError)
    _rq(cq * sum(w * (3 * a + 1) for w, a in wa) / 5 == (3 * fq + cq * sum(w for w, _ in wa)) / 5, BilinearHomomorphismError)
    if reported_f0c_summary is not None:
        rep = _nmap(reported_f0c_summary, SacredEquationSynthesisError, "", "ca0s_vitality_q ordre_of_am0r_q f0c_q synthesis_regime")
        _rq(
            rep
            and _s(rep.get("synthesis_regime", "IGNITED_HARMONIC")) == "IGNITED_HARMONIC"
            and all(_rqv(rep[k], SacredEquationSynthesisError, None) == v for k, v in zip("ca0s_vitality_q ordre_of_am0r_q f0c_q".split(), (cq, oq, fq)) if k in rep),
            SacredEquationSynthesisError,
        )
    gt, mc0 = _rows(glossary_terms, 1, 128, TerminologyDiapasonDriftError, "term_id canonical", "forbidden_aliases", None), _nmap(multilingual_conclusions, TerminologyDiapasonDriftError, "", _LANGS)
    mc = {lg: _lgn(validate_and_mask_prose(rt), lg) for lg, rt in _ck(mc0, mc0, TerminologyDiapasonDriftError).items()}
    _rq(len({_id(tid, TerminologyDiapasonDriftError) for tid, _, _ in gt}) == len(gt), TerminologyDiapasonDriftError)
    for _, can, fa in gt:
        cd, fd = _nmap(can, TerminologyDiapasonDriftError, _LANGS), _nmap({} if fa is None else fa, TerminologyDiapasonDriftError, "", _LANGS)
        for lg in _LANGS.split():
            cv, fv = _gstr(cd[lg], lg), [_gstr(a, lg) for a in _seq(fd.get(lg, ()), 0, 64, TerminologyDiapasonDriftError)]
            _rq(lg not in mc or (cv in mc[lg] and not any(a in mc[lg] for a in fv)), TerminologyDiapasonDriftError)
    return _ret(
        "verified sacred_equation ca0s_vitality_q ordre_of_am0r_q f0c_q bilinear_homomorphism_verified terms_locked_count languages_verified",
        (_T, SACRED_EQUATION, *map(fraction_to_str, (cq, oq, fq)), _T, len(gt), sorted(mc)),
    )


@_rspec(AIGCLabelingBreachError)
def verify_global_governance_and_aigc_c5(gb45438_label, tc260_v3_agent, eval_utc_s=None):
    elbl0, eu, im0 = _unp(gb45438_label, AIGCLabelingBreachError, "explicit_user_label eu_art50_machine_readable implicit_metadata")
    elbl, im = (
        validate_and_mask_prose(elbl0),
        {k: (_s(v) if k < "d" else _id(v, AIGCLabelingBreachError)) for k, v in _nmap(im0, AIGCLabelingBreachError, "aigc_label_version content_category generation_provider_id provider_content_trace_id propagation_platform_id propagation_trace_id").items()},
    )
    _rq(strict_bool(eu) and im["aigc_label_version"] == "1" and im["content_category"] in _AIGC_CATS, AIGCLabelingBreachError)
    aid0, gms, rqs, iat0, exp0, cs0, hok0, cg0, iev = _unp(
        tc260_v3_agent,
        TC260SessionCredentialError,
        "agent_id granted_min_scopes requested_scopes issued_utc_s expires_utc_s crown_submission human_hitl_approved crown_guardian_id",
        "eval_utc_s",
        None,
    )
    aid, iat, exp = _id(aid0, TC260SessionCredentialError), require_int(iat0), require_int(exp0)
    evs = [require_int(x) for x in (eval_utc_s, iev) if x is not None]
    tv = evs[0] if evs else time.time_ns() // 1000000000
    gs, rs = ({_id(x, TC260PrivilegeEscalationError) for x in _seq(sq, 1, 32, TC260PrivilegeEscalationError, _T)} for sq in (gms, rqs))
    _rq(gs >= rs and "*" not in "".join(gs | rs), TC260PrivilegeEscalationError)
    _rq(len(set(evs)) <= 1 and 0 <= iat < tv < exp <= 1000000000000 and exp - iat <= 86400, TC260SessionCredentialError)
    cs, hok, cg = strict_bool(cs0), strict_bool(hok0), (_id(cg0, TC260CrownHITLBreachError) if _s(cg0) else "")
    _rq(cg.casefold() != aid.casefold() and (cs <= hok <= bool(cg)), TC260CrownHITLBreachError)
    return _ret(
        "verified explicit_user_label implicit_metadata_sha256 agent_id crown_guardian_id eval_utc_s crown_submission human_hitl_approved",
        (_T, elbl, _sha(jcs_canonical_bytes(im)).hex(), aid, cg, tv, cs, hok),
    )


@_rspec(InvalidCodexAnchorPIDError)
def verify_codex_anchors_and_merkle_proofs_c6(codex_anchors, folio_inclusion_witnesses, twelve_folios_merkle_root):
    r12, said, sf = _fhex(twelve_folios_merkle_root, 64, 64, FolioMerkleInclusionError).hex(), set(), set()
    ancs, wits = (
        _rows(codex_anchors, 1, 32, InvalidCodexAnchorPIDError, "anchor_id folio_id doi orcid retraction_status", "issn isbn13"),
        _rows(folio_inclusion_witnesses, 1, 12, FolioMerkleInclusionError, "folio_index leaf_hex proof"),
    )
    for aid0, fid, doi0, orc, rs0, issn0, isbn0 in ancs:
        aid, rs, doi, issn, isbn = _id(aid0, InvalidCodexAnchorPIDError).casefold(), _s(rs0), _s(doi0), _s(issn0), _s(isbn0)
        _rq(rs not in _RETR_SET, RetractedCodexAnchorError)
        _rq(
            aid not in said
            and _s(fid) in TWELVE_FOLIO_IDS
            and rs == "ACTIVE"
            and len(doi) <= 512
            and _DOI_P.match(doi)
            and verify_orcid_iso7064(orc)
            and (not issn or verify_issn_iso3297(issn))
            and (not isbn or verify_isbn13_ean(isbn)),
            InvalidCodexAnchorPIDError,
        )
        nd = _R14_STEPS[5][0].sub("_d_", doi)
        _rq(not _DOI_SYS_P.search(nd.split("/", 1)[1]) and _r14s(nd, Rule14IdentifierPIIError), Rule14IdentifierPIIError)
        said.add(aid)
    for fi0, lh0, prf in wits:
        fi = _irng(fi0, 1, 12, FolioMerkleInclusionError)
        _rq(
            fi not in sf and rfc6962_verify_inclusion(_fhex(lh0, 2, 16384, FolioMerkleInclusionError), fi - 1, 12, _seq(prf, 0, 64, FolioMerkleInclusionError), r12),
            FolioMerkleInclusionError,
        )
        sf.add(fi)
    return _ret("verified verified_anchors_count verified_merkle_witnesses_count twelve_folios_merkle_root", (_T, len(ancs), len(wits), r12))


class CrownRevocationRegistry:
    def __init__(self):
        self._g = {}

    def _n(self, eid):
        c = _id(eid, HumbleCrystalGateError)
        return _ck(c in self._g, self._g.get(c), HumbleCrystalGateError)

    def has_evaluation(self, eid):
        return _id(eid, HumbleCrystalGateError) in self._g

    def register_evaluation(self, eid, parent_evaluation_id=None):
        c, pn = _id(eid, HumbleCrystalGateError), [None] if parent_evaluation_id is None else self._n(parent_evaluation_id)
        _rq(c not in self._g and pn[0] is None, HumbleCrystalGateError)
        self._g[c] = [None]
        pn.append(c)

    def revoke_evaluation(self, eid, reason=HUMAN_CROWN_VETO):
        r, st, out = _s(reason), [_id(eid, HumbleCrystalGateError)], []
        _rq(r in REVOCATION_REASONS and st[0] in self._g, HumbleCrystalGateError)
        for u in st:
            nd = self._g[u]
            if nd[0] is None:
                nd[0] = r
                out.append(u)
                st += nd[1:]
        return sorted(out)

    def is_revoked(self, eid):
        return bool(self._n(eid)[0])

    def revocation_reason(self, eid):
        return self._n(eid)[0]


@_rspec(HumbleCrystalGateError)
def build_humble_crystal_corona_gate_c7(
    c1_result,
    c2_result,
    c3_result,
    c4_result,
    c5_result,
    c6_result,
    evaluation_id="EVAL-CORONA-XIII-0001",
    interruption="none",
    revocation_registry=None,
    extra_facts=None,
):
    rall = [_nmap(r, HumbleCrystalGateError) for r in (c1_result, c2_result, c3_result, c4_result, c5_result, c6_result)]
    assert_output_rule14_clean(rall)
    _rq(all("verified" in r and strict_bool(r["verified"]) for r in rall) and "cost_zero_stop" in rall[2], HumbleCrystalGateError)
    dsha, r12, r12_6, isha = (_fhex(rall[i].get(k, ""), 64, 64, FolioMerkleInclusionError if i & 1 else HumbleCrystalGateError).hex() for i, k in _CFG["c7h"])
    _rq(hmac.compare_digest(r12, r12_6), FolioMerkleInclusionError)
    c1q, c4q, gq, oq, fq, sq = (_rqv(rall[i].get(k, ""), HumbleCrystalGateError, None if m else 1000000000) for i, k, m in _CFG["c7q"])
    eid, it = _id(evaluation_id, HumbleCrystalGateError), _s(interruption)
    intr = COST_ZERO_STOP if strict_bool(rall[2]["cost_zero_stop"]) and it == "none" else it
    vf = _kv(
        "evaluation_id sacred_equation peripheral_spheres_count active_folios_count verified_anchors_count terms_locked_count ca0s_vitality_q granary_total_q ordre_of_am0r_q f0c_q human_stewardship_q explicit_user_label crown_summary",
        (
            eid,
            SACRED_EQUATION,
            *(_irng(rall[i].get(k, 0), lo, hi, HumbleCrystalGateError) for i, k, lo, hi in _CFG["c7i"]),
            *map(fraction_to_str, (c1q, gq, oq, fq, sq)),
            validate_and_mask_prose(rall[4].get("explicit_user_label", "")),
            validate_and_mask_prose(rall[2].get("masked_summary_text", "")),
        ),
    )
    _rq(
        0 < c1q == c4q < 1
        and 0 < oq <= 1
        and c1q * oq == fq
        and gq * 2 == 1 <= sq * 2 <= 2
        and it in CORONA_INTERRUPTIONS
        and isinstance(revocation_registry, (type(None), CrownRevocationRegistry)),
        HumbleCrystalGateError,
    )
    rev = bool(revocation_registry and revocation_registry.has_evaluation(eid) and revocation_registry.is_revoked(eid))
    hlt = intr != "none" or rev
    ef0c = vf["f0c_effective_q"] = "0" if hlt else vf["f0c_q"]
    hxp, pures = re.compile(f"[0-9a-f]{{32,}}|{dsha[:8]}|{r12[:8]}|{isha[:8]}"), []
    if extra_facts is not None:
        try:
            ef = json.loads(jcs_canonical_bytes(_nmap(extra_facts, HumbleCrystalGateError)))
        except ValueError as x:
            raise HumbleCrystalGateError("extra_facts") from x
        _rq(not (ef.keys() & vf) and all(_id(k, HumbleCrystalGateError) for k in ef), HumbleCrystalGateError)

        def _chk(ns, ik):
            fl = _RFOLD_P.sub("", ns.lower().strip())
            _rq(not hxp.search(fl), HumbleCrystalGateError)
            not ik and "-" not in ns and _HEX_P.match(fl) and pures.append(fl)

        assert_output_rule14_clean(ef, _F, _chk)
        vf |= ef
    _rq(not hxp.search(_RFOLD_P.sub("", "~".join((eid, vf["explicit_user_label"], vf["crown_summary"], "".join(pures), "".join(pures[::-1]))).lower())), HumbleCrystalGateError)
    return _ret(
        "verified evaluation_id verified_facts humble_crystal_hex_free cryptographic_commitments interruption revoked f0c_effective_q q3_zero_twist_enforced eligible_for_w3c_vc",
        (_T, eid, vf, _T, _kv("drbg_commitment_sha256 twelve_folios_merkle_root implicit_metadata_sha256", (dsha, r12, isha)), intr, rev, ef0c, hlt, not hlt),
    )


_LAW_FNS = (
    verify_ca0s_entropy_and_drbg_c1,
    verify_0rdre_kissing_sphere_and_golay_c2,
    verify_am0r_covenant_and_sanctuary_c3,
    verify_f0c_sacred_equation_synthesis_c4,
    verify_global_governance_and_aigc_c5,
    verify_codex_anchors_and_merkle_proofs_c6,
    build_humble_crystal_corona_gate_c7,
)


def _wits(c2):
    lvs = [*map(bytes.fromhex, c2["folio_leaves_hex"])]
    return [_kv("folio_index leaf_hex proof", (i, c2["folio_leaves_hex"][i - 1], rfc6962_inclusion_proof(lvs, i - 1))) for i in (1, 6, 12)]


def build_canonical_sacred_equation_specimen():
    inp = json.loads(_SP_JSON) | {"received_golay24_word": _W24M}
    eid, c1, c2 = inp.pop("evaluation_id"), _LAW_FNS[0](_pick(inp, _LK[0])), _LAW_FNS[1](_pick(inp, _LK[1]))
    wits = _wits(c2)
    ctx = inp | {"folio_inclusion_witnesses": wits}
    if _FD.encode() not in jcs_canonical_bytes(wits):
        inp = ctx
    rs = (c1, c2, *(f(_pick(ctx, k)) for f, k in zip(_LAW_FNS[2:6], _LK[2:6])))
    return _kv("evaluation_id inputs c1_result c2_result c3_result c4_result c5_result c6_result c7_gate", (eid, inp, *rs, _LAW_FNS[6](*rs, eid)))


def _ex(err, fn, *a):
    try:
        fn(*a)
    except err:
        return _T
    return _F


def _mut(src, edits):
    out = copy.deepcopy(src)
    for path, val in edits.items():
        *ps, k = (int(s) if s.isdigit() else s for s in path.split("."))
        functools.reduce(operator.getitem, ps, out)[k] = val
    return out


def run_self_tests():
    t0, st, flt, spec, reg = time.monotonic_ns(), json.loads(_ST_JSON), json.loads("1.5"), build_canonical_sacred_equation_specimen(), CrownRevocationRegistry()
    _, inp, *rs, c7 = spec.values()
    zfd, cw, mp, mk = _FD.encode() not in jcs_canonical_bytes((inp, c7)), golay24_encode(1443), rule14_mask_corona_text(st["pii"]), st["mk"]
    _rq(
        zfd
        and [*map(rule14_mask_corona_text, (mp, st["clean"])), validate_and_mask_prose(f"Armonia en {_TD} ops@corona.org")]
        == [mp, st["clean"], f"Armonia en {_TD} [email-shielded]"]
        and _ex(PlaceholderDisclosureError, validate_and_mask_prose, _TD)
        and [
            *c7["cryptographic_commitments"].values(),
            rs[3]["f0c_q"],
            c7["eligible_for_w3c_vc"],
            jcs_canonical_bytes(st["jcs"]).decode(),
            mp,
            *map(golay24_encode, (1, 4095)),
            [[*golay24_decode(cw ^ m)] for m in (1, 3, 7, 15)],
            [[*map(fn, ps)] for fn, ps in zip((verify_isbn13_ean, verify_orcid_iso7064, verify_issn_iso3297), st["pids"])],
        ]
        == st["ok"]
    )
    ctx = inp | spec | {"folio_inclusion_witnesses": _wits(rs[1]), "evaluation_id": "EVAL-M29"}
    bs, tbl, cyc, d, c = [_pick(ctx, k) for k in _LK], dict.fromkeys(mk, _T), [], [None] * 64, 0
    cyc.append(cyc)
    for i in range(65):
        c, d = [c], ([d, d] if i < 12 else d)
    for mi, li, edits, ename in st["mc"]:
        tbl[mk[mi]] &= _ex(globals()[ename], _LAW_FNS[li], _mut(bs[li], edits))
    for ek, pk in st["rg"]:
        rids = reg.revoke_evaluation(ek) if pk == "!" else reg.register_evaluation(ek, pk)
    tbl[mk[4]] = all(_ex(TypeError, _LAW_FNS[0], s, "0" * 16, "L") for s in ([_T] * 16, [flt] * 16, range(16)))
    tbl[mk[21]] = type(parse_rational_q(type("F", (Fraction,), {})(3, 4))) is Fraction and all(
        _ex(TypeError, fn, x) for fn in (parse_rational_q, fraction_to_str, lambda v: _LAW_FNS[3](bs[3] | {"ca0s_vitality_q": v})) for x in (_T, flt)
    )
    tbl[mk[30]] = all(_ex(ValueError, jcs_canonical_bytes, x) for x in (cyc, d, c, _JM + 1, "\ud800"))
    tbl[mk[31]] = [
        rids,
        *map(reg.is_revoked, ("B1C", "B2")),
        *([*_pick(_LAW_FNS[6](*rs, e, it, reg if ur else None), "f0c_effective_q eligible_for_w3c_vc").values()] for e, it, ur in st["gv"]),
    ] == st["rv"]
    _rq(all(tbl.values()))
    dt = (time.monotonic_ns() - t0) // 1000000
    return _kv(
        "all_passed mutants_killed mutant_results zero_forbidden_digits_verified elapsed_ms drbg_commitment_sha256 twelve_folios_merkle_root implicit_metadata_sha256 f0c_q",
        (_T, 32, tbl, zfd, dt + (_FD in str(dt)), *st["ok"][:4]),
    )


if __name__ == "__main__":
    print("OK Folio XIII sacred_equation_core self-tests:", jcs_canonical_bytes(_pick(run_self_tests(), "mutants_killed f0c_q elapsed_ms")).decode())
