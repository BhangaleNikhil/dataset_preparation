## Total Columns

['file_change_id', 'hash', 'filename', 'old_path', 'new_path',
       'change_type', 'diff', 'diff_parsed', 'num_lines_added',
       'num_lines_deleted', 'code_after', 'code_before', 'nloc', 'complexity',
       'token_count', 'programming_language', 'cve_id', 'repo_url', 'rel_type',
       'score', 'extraction_status', 'published_date', 'last_modified_date',
       'description', 'cvss2_vector_string', 'cvss2_authentication',
       'cvss2_confidentiality_impact', 'cvss2_integrity_impact',
       'cvss2_availability_impact', 'cvss2_base_score', 'cvss3_vector_string',
       'cvss3_attack_vector', 'cvss3_attack_complexity',
       'cvss3_privileges_required', 'cvss3_user_interaction', 'cvss3_scope',
       'cvss3_confidentiality_impact', 'cvss3_integrity_impact',
       'cvss3_availability_impact', 'cvss3_base_score', 'cvss3_base_severity',
       'cvss2_exploitability_score', 'cvss2_impact_score',
       'cvss3_exploitability_score', 'cvss3_impact_score', 'reference_json',
       'weakness_json', 'configurations_json', 'cvss2_access_vector',
       'cvss2_access_complexity', 'cvss4_vector_string', 'cvss4_attack_vector',
       'cvss4_attack_complexity', 'cvss4_attack_requirements',
       'cvss4_privileges_required', 'cvss4_user_interaction',
       'cvss4_vuln_confidentiality_impact', 'cvss4_vuln_integrity_impact',
       'cvss4_vuln_availability_impact', 'cvss4_sub_confidentiality_impact',
       'cvss4_sub_integrity_impact', 'cvss4_sub_availability_impact',
       'cvss4_base_score', 'cvss4_base_severity', 'cwe_dict']

## Columns to keep

['file_change_id', 'hash', 'filename', 'old_path', 'new_path',
       'change_type', 'diff', 'diff_parsed', 'num_lines_added',
       'num_lines_deleted', 'code_after', 'code_before', 'nloc', 'programming_language', 'cve_id', 'repo_url', 'rel_type',
       'score','description', 'cwe_dict']

## Columns to Drop
[
    'complexity',
    'token_count', 'extraction_status', 'published_date', 'last_modified_date',
    'cvss2_vector_string', 'cvss2_authentication',
    'cvss2_confidentiality_impact', 'cvss2_integrity_impact',
    'cvss2_availability_impact', 'cvss2_base_score', 'cvss3_vector_string',
    'cvss3_attack_vector', 'cvss3_attack_complexity',
    'cvss3_privileges_required', 'cvss3_user_interaction', 'cvss3_scope',
    'cvss3_confidentiality_impact', 'cvss3_integrity_impact',
    'cvss3_availability_impact', 'cvss3_base_score', 'cvss3_base_severity',
    'cvss2_exploitability_score', 'cvss2_impact_score',
    'cvss3_exploitability_score', 'cvss3_impact_score', 'reference_json',
    'weakness_json', 'configurations_json', 'cvss2_access_vector',
    'cvss2_access_complexity', 'cvss4_vector_string', 'cvss4_attack_vector',
    'cvss4_attack_complexity', 'cvss4_attack_requirements',
    'cvss4_privileges_required', 'cvss4_user_interaction',
    'cvss4_vuln_confidentiality_impact', 'cvss4_vuln_integrity_impact',
    'cvss4_vuln_availability_impact', 'cvss4_sub_confidentiality_impact',
    'cvss4_sub_integrity_impact', 'cvss4_sub_availability_impact',
    'cvss4_base_score', 'cvss4_base_severity' 
]